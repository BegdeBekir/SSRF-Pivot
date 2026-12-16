package io.github.begdebekir.burp.ssrfpivot;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * One Collaborator poller per extension. Assessments register the payload they are about to send and then wait; a
 * single daemon thread asks the Collaborator client for all of its interactions at most once per {@code intervalMs}
 * (3 s in the extension) and hands each interaction to the waiter of its payload. Two concurrent assessments therefore
 * share one poll instead of each polling on its own.
 *
 * <p>Waits are bounded: a waiter returns when its payload produced an interaction, when a poll fails, when the poller
 * is stopped (extension unload), or once its deadline has passed and at least one poll that started after the probe
 * was sent has completed, so a short wait is never decided before the first look. A hard limit of the deadline plus
 * two intervals and {@link #HARD_SLACK_MS} covers a poll that never returns.</p>
 */
final class CollabPoller {
    /** One interaction as the poller needs it: the payload's interaction id and the type name (DNS, HTTP, SMTP). */
    record Hit(String id, String type) {}

    /** Returns every interaction of the client (Burp: {@code CollaboratorClient.getAllInteractions()}). */
    interface Source {
        List<Hit> poll() throws Exception;
    }

    /** The outcome of one wait: the interaction types seen, or the poll error that ended the wait early. */
    record Result(List<String> kinds, String error) {
        boolean found() { return !kinds.isEmpty(); }
    }

    static final long HARD_SLACK_MS = 5000;

    /** A registered payload. {@code armedAt}: poll-start counter when the probe had been sent (-1 = not yet). */
    static final class Waiter {
        final String id;
        final String host;
        final Set<String> kinds = new TreeSet<>();
        long armedAt = -1;
        String error;

        Waiter(String id, String host) {
            this.id = id;
            this.host = host == null ? "" : host.toLowerCase(java.util.Locale.ROOT);
        }
    }

    private final Source source;
    private final long intervalMs;
    private final Consumer<Exception> onError;
    private final Map<String, Waiter> waiters = new ConcurrentHashMap<>();
    private final Object lock = new Object();
    private Thread thread;
    private volatile boolean stopped;
    private long lastPollStart = Long.MIN_VALUE / 2;   // ms
    private long started;            // number of polls started
    private long completedStart;     // start number of the last completed poll
    private int polls;

    CollabPoller(Source source, long intervalMs, Consumer<Exception> onError) {
        this.source = source;
        this.intervalMs = intervalMs;
        this.onError = onError;
    }

    /** Registers a payload before the probe that carries it is sent. */
    Waiter register(String id, String host) {
        Waiter w = new Waiter(id, host);
        waiters.put(id, w);
        return w;
    }

    /** Waits for an interaction of a registered payload (call after sending the probe). Bounded; never throws. */
    Result await(Waiter w, int seconds) {
        long deadline = System.currentTimeMillis() + Math.max(0, seconds) * 1000L;
        long hardDeadline = deadline + 2 * intervalMs + HARD_SLACK_MS;
        try {
            synchronized (lock) {
                w.armedAt = started;
                ensureThread();
                lock.notifyAll();
                while (true) {
                    if (!w.kinds.isEmpty()) return new Result(new ArrayList<>(w.kinds), null);
                    if (w.error != null) return new Result(List.of(), w.error);
                    if (stopped) return new Result(List.of(), "the extension is unloading");
                    long now = System.currentTimeMillis();
                    boolean looked = completedStart > w.armedAt;
                    if ((now >= deadline && looked) || now >= hardDeadline) return new Result(List.of(), null);
                    long until = now < deadline ? deadline : hardDeadline;
                    lock.wait(Math.max(1, Math.min(until - now, 250)));
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result(List.of(), "interrupted");
        } finally {
            waiters.remove(w.id);
        }
    }

    /** Stops the poller thread and releases every waiter (extension unload). */
    void stop() {
        stopped = true;
        synchronized (lock) {
            lock.notifyAll();
        }
        Thread t = thread;
        if (t != null) t.interrupt();
    }

    /** Number of polls made so far (for tests). */
    int polls() {
        synchronized (lock) {
            return polls;
        }
    }

    int waiting() {
        return waiters.size();
    }

    private void ensureThread() {
        if (thread != null || stopped) return;
        thread = new Thread(this::loop, "ssrfpivot-collaborator-poller");
        thread.setDaemon(true);
        thread.start();
    }

    private boolean armedWaiter() {
        for (Waiter w : waiters.values()) if (w.armedAt >= 0) return true;
        return false;
    }

    private void loop() {
        while (!stopped) {
            long myStart;
            try {
                synchronized (lock) {
                    while (!stopped && !armedWaiter()) lock.wait(1000);
                    if (stopped) return;
                    long wait = lastPollStart + intervalMs - System.currentTimeMillis();
                    if (wait > 0) {
                        lock.wait(wait);
                        continue;       // re-check: a waiter may have finished, or the poller stopped
                    }
                    lastPollStart = System.currentTimeMillis();
                    myStart = ++started;
                    polls++;
                }
            } catch (InterruptedException e) {
                return;
            }
            List<Hit> hits = null;
            Exception failure = null;
            try {
                hits = source.poll();
            } catch (Exception e) {
                failure = e;
            }
            if (failure != null) onError.accept(failure);
            synchronized (lock) {
                for (Waiter w : waiters.values()) {
                    if (w.armedAt < 0 || w.armedAt >= myStart) continue;
                    if (failure != null) w.error = "Collaborator poll failed: " + failure;
                }
                if (hits != null) for (Hit h : hits) dispatch(h);
                completedStart = myStart;
                lock.notifyAll();
            }
        }
    }

    /** Matches an interaction to the waiter of its payload (by interaction id, or the payload host it starts). */
    private void dispatch(Hit h) {
        if (h == null || h.id() == null || h.id().isEmpty()) return;
        String id = h.id().toLowerCase(java.util.Locale.ROOT);
        Waiter w = waiters.get(h.id());
        if (w == null)
            for (Waiter c : waiters.values())
                if (c.id.equalsIgnoreCase(id) || c.host.startsWith(id + ".")) { w = c; break; }
        if (w != null) w.kinds.add(h.type() == null ? "UNKNOWN" : h.type());
    }
}
