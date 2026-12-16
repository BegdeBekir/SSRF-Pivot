package io.github.begdebekir.burp.ssrfpivot;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;
import io.github.begdebekir.burp.ssrfpivot.Oracle.Outcome;
import io.github.begdebekir.burp.ssrfpivot.Oracle.Reach;
import io.github.begdebekir.burp.ssrfpivot.Oracle.Sample;
import io.github.begdebekir.burp.ssrfpivot.Targets.Url;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SSRF-Pivot — impact assessment for a fetch parameter that is already known or suspected to be vulnerable to SSRF.
 *
 * <p>Step 0 proves the server fetches the parameter's URL (a Burp Collaborator interaction); without that proof the
 * assessment stops as UNVERIFIABLE. Step 1 learns, from three baselines, how the application reports a successful
 * fetch, a refused connection and an unresolvable host. Step 2 builds a reachability map over a user-editable list of
 * internal targets (REACHABLE / CLOSED / FILTERED / UNKNOWN, each with its response as evidence). Step 3 tests, for every
 * address the application's filter refuses, whether equivalent spellings of the same address are treated differently.
 * The chosen request is replayed with its own method and body; only http(s) URLs are placed in the parameter, and nothing
 * runs without a context-menu action.</p>
 *
 * <p><b>Why this is a manual tool and not an active scan check.</b> SSRF-Pivot does not detect SSRF: Burp Scanner
 * already does that with its own out-of-band (Collaborator) checks, and a scan check here would only duplicate them.
 * It starts from one parameter the tester has chosen as a confirmed or suspected fetch parameter, waits up to the
 * configured Collaborator wait (up to two minutes) to prove the fetch, and then deliberately points the server at up to
 * the request budget (150 by default, up to 2 000) of internal addresses, the cloud metadata service and alternative
 * spellings of refused addresses. Run by the scanner on every audited insertion point, that would send internal-network
 * and metadata requests through every URL-like parameter of every crawled request, with multi-second waits per
 * parameter. The assessment therefore runs only from the context menu, on the parameter the tester picks; its confirmed
 * findings are added to the site map with {@code api.siteMap().add}, and a failed insertion is logged.</p>
 */
public class SsrfPivotExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab keeps the short name. */
    static final String NAME = "SSRF-Pivot \u2013 SSRF Reachability Mapper";
    static final String TAB = "SSRF-Pivot";
    static final String MENU = "SSRF-Pivot: assess this fetch parameter";
    /** Collaborator poll interval of the shared poller (all assessments together). */
    static final long POLL_MS = 3000;
    static final String COLLAB_HELP = "Check that this is Burp Suite Professional with Burp Collaborator enabled "
            + "(Settings > Project > Collaborator), then click Retry.";
    private static final Color ERROR_RED = new Color(0xC0, 0x30, 0x30);

    private MontoyaApi api;
    private ExecutorService pool;
    private volatile CollaboratorClient client;
    private volatile CollabPoller poller;
    private volatile String collabError = "";
    private volatile ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger assessed = new AtomicInteger();
    private final AtomicInteger reachableInternal = new AtomicInteger();
    private final AtomicInteger bypasses = new AtomicInteger();
    private final AtomicInteger failures = new AtomicInteger();
    private volatile String lastFailure = "";

    private JTextArea targets;
    private JTextArea hostnames;
    private JTextField redirectTemplate;
    private JSpinner collabWait;
    private JSpinner delayMs;
    private JSpinner budget;
    private JCheckBox onlyInScope;
    private JCheckBox reportIssues;
    private JLabel stats;
    private JLabel failureStatus;
    private JLabel redirectError;
    private JLabel targetsError;
    private JLabel collabStatus;
    private JPanel collabBanner;
    private JLabel collabBannerText;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "ssrfpivot", 2);
        initCollaborator();
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            CollabPoller p = poller;
            if (p != null) p.stop();
            ResultsTable t = table;
            if (t != null) t.saveNow();
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded. Right-click a request with a fetch (URL) parameter and choose \""
                + MENU + "\". Burp Collaborator: " + (client != null ? "available" : "NOT available (" + collabError
                + "); assessments are disabled until it is"));
    }

    // ------------------------------------------------------------------ Collaborator

    /** Creates the Collaborator client and the shared poller; on failure disables assessments and says why. */
    void initCollaborator() {
        CollabPoller old = poller;
        if (old != null) old.stop();
        try {
            CollaboratorClient c = api.collaborator().createClient();
            if (c == null) throw new IllegalStateException("Burp returned no Collaborator client");
            poller = new CollabPoller(() -> hits(c), POLL_MS,
                    e -> api.logging().logToError(TAB + ": Collaborator poll failed (shared poller): " + e, e));
            collabError = "";
            client = c;
            Ui.later(this::showCollaboratorState);
        } catch (RuntimeException | LinkageError e) {
            collaboratorUnavailable(e.getMessage() == null ? e.toString() : e.getMessage());
        }
    }

    /** Puts the extension in the "Collaborator unavailable" state: run action disabled, warning banner shown. */
    void collaboratorUnavailable(String reason) {
        client = null;
        CollabPoller p = poller;
        poller = null;
        if (p != null) p.stop();
        collabError = reason == null || reason.isBlank() ? "unknown reason" : reason;
        api.logging().logToError(TAB + ": Burp Collaborator is not available (" + collabError + "). Assessments are "
                + "disabled because the outbound fetch cannot be proved. " + COLLAB_HELP);
        Ui.later(this::showCollaboratorState);
    }

    /** Retry button: creates the client again off the event thread. */
    void retryCollaborator() {
        Workers.run(api, pool, this::initCollaborator);
    }

    private static List<CollabPoller.Hit> hits(CollaboratorClient c) {
        List<CollabPoller.Hit> out = new ArrayList<>();
        for (Interaction i : c.getAllInteractions())
            out.add(new CollabPoller.Hit(String.valueOf(i.id()), i.type() == null ? null : i.type().name()));
        return out;
    }

    /** Must be called on the EDT. */
    private void showCollaboratorState() {
        if (collabBanner == null) return;
        boolean ok = client != null;
        collabBanner.setVisible(!ok);
        collabBannerText.setText("Burp Collaborator is unavailable (" + collabError + "). SSRF-Pivot needs it to prove the "
                + "fetch, so the assess action is disabled. " + COLLAB_HELP);
        collabStatus.setText(ok ? "Burp Collaborator: ready (one shared poll every " + POLL_MS / 1000 + " s)"
                : "Burp Collaborator: NOT available, assessments disabled");
        collabStatus.setForeground(ok ? stats.getForeground() : ERROR_RED);
        collabBanner.revalidate();
        collabBanner.repaint();
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        targets = Ui.area(9, Ui.pref(api, "sp.targets", Targets.DEFAULT_TARGETS), mono);
        hostnames = Ui.area(4, Ui.pref(api, "sp.hosts",
                "# Internal host names you know of (one per line), e.g. from JavaScript, headers or errors:\n# jenkins.corp.local\n"), mono);
        redirectTemplate = new JTextField(Ui.pref(api, "sp.redirect", ""), 36);
        redirectTemplate.setToolTipText("Optional: a redirector you control that answers 30x to the target, with {target} for the "
                + "URL-encoded target, e.g. https://redirect.example.net/?to={target}. Used only for addresses the filter refuses.");
        collabWait = new JSpinner(new SpinnerNumberModel(intPref("sp.wait", 10), 1, 120, 1));
        delayMs = new JSpinner(new SpinnerNumberModel(intPref("sp.delay", 100), 0, 10000, 50));
        budget = new JSpinner(new SpinnerNumberModel(intPref("sp.budget", 150), 10, 2000, 10));
        onlyInScope = new JCheckBox("Only assess in-scope requests", Ui.prefBool(api, "sp.scope", true));
        reportIssues = new JCheckBox("Report findings as Burp issues", Ui.prefBool(api, "sp.issues", true));
        stats = new JLabel(statsText());
        failureStatus = Ui.plainLabel(" ");
        redirectError = Ui.plainLabel(" ");
        redirectError.setForeground(ERROR_RED);
        targetsError = Ui.plainLabel(" ");
        targetsError.setForeground(ERROR_RED);
        collabStatus = Ui.plainLabel(" ");

        collabBannerText = Ui.plainLabel(" ");
        collabBannerText.setForeground(ERROR_RED);
        collabBanner = new JPanel(new BorderLayout(8, 0));
        collabBanner.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(ERROR_RED),
                BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        collabBanner.add(collabBannerText, BorderLayout.CENTER);
        collabBanner.add(Ui.button("Retry", e -> retryCollaborator()), BorderLayout.EAST);

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton reset = Ui.button("Default targets", e -> targets.setText(Targets.DEFAULT_TARGETS));
        DocumentListener dl = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { validateSettings(); }
            @Override public void removeUpdate(DocumentEvent e) { validateSettings(); }
            @Override public void changedUpdate(DocumentEvent e) { validateSettings(); }
        };
        targets.getDocument().addDocumentListener(dl);
        hostnames.getDocument().addDocumentListener(dl);
        redirectTemplate.getDocument().addDocumentListener(dl);

        JPanel left = Ui.stack(
                Ui.titled("Targets (http/https URLs, one per line)", Ui.scroll(targets)),
                Ui.titled("Internal host names (optional)", Ui.scroll(hostnames)),
                targetsError);
        JPanel right = Ui.stack(
                Ui.field("Collaborator wait (s): ", collabWait),
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.field("Request budget per assessment: ", budget),
                Ui.field("Redirector template (optional): ", redirectTemplate),
                redirectError,
                Ui.row(onlyInScope, reportIssues),
                Ui.row(save, reset),
                Ui.row(collabStatus),
                Ui.row(stats),
                Ui.row(failureStatus));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        ResultsTable t = new ResultsTable(api,
                new String[]{"#", "Parameter", "Step", "Target", "Response", "Result", "Endpoint"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        t.persistIn("table");
        t.setReportTitle("SSRF-Pivot — SSRF reachability map");
        t.setColumnWidths(45, 90, 110, 300, 110, 420, 300);
        table = t;

        JPanel north = new JPanel(new BorderLayout());
        north.add(Ui.header("SSRF-Pivot — what can this fetch parameter reach?",
                "Confirms the fetch with Burp Collaborator, learns how the app reports success / refused / unresolvable, then maps "
                        + "internal targets (<b>REACHABLE</b> / <b>CLOSED</b> / <b>FILTERED</b> / <b>UNKNOWN</b>) and checks whether the URL "
                        + "filter treats other spellings of a refused address differently. Every probe <b>resends the original request</b> "
                        + "(same method and body, only the chosen value replaced): use it on idempotent fetch endpoints such as "
                        + "previews, imports or webhook tests."), BorderLayout.NORTH);
        north.add(collabBanner, BorderLayout.SOUTH);

        JPanel top = new JPanel(new BorderLayout());
        top.add(north, BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(t, BorderLayout.CENTER);
        validateSettings();
        showCollaboratorState();
        updateStats();
        return root;
    }

    private int intPref(String key, int def) {
        try {
            return Integer.parseInt(Ui.pref(api, key, String.valueOf(def)).trim());
        } catch (NumberFormatException e) {
            return def;     // a stored value that is not a number: the default is the intended fallback
        }
    }

    /**
     * Shows, next to the fields, every setting that will be ignored or skipped. Must be called on the EDT.
     * @return true when every setting is usable as typed
     */
    private boolean validateSettings() {
        if (redirectError == null) return true;
        String problem = Targets.redirectProblem(redirectTemplate.getText());
        redirectError.setText(problem == null ? " " : "Redirector phase will be skipped: " + problem
                + " (example: https://redirect.example.net/?to={target})");
        List<String> badTargets = Targets.invalidTargets(targets.getText());
        List<String> badHosts = Targets.invalidHostnames(hostnames.getText());
        List<String> parts = new ArrayList<>();
        if (!badTargets.isEmpty()) parts.add("target line(s) that are not http/https URLs will be skipped: " + shortList(badTargets));
        if (!badHosts.isEmpty()) parts.add("host name(s) that are not valid will be skipped: " + shortList(badHosts));
        targetsError.setText(parts.isEmpty() ? " " : String.join("; ", parts));
        return problem == null && parts.isEmpty();
    }

    static String shortList(List<String> l) {
        List<String> head = l.size() > 5 ? l.subList(0, 5) : l;
        return String.join(", ", head) + (l.size() > 5 ? " (+" + (l.size() - 5) + " more)" : "");
    }

    private void saveSettings() {
        validateSettings();
        Ui.savePref(api, "sp.targets", targets.getText());
        Ui.savePref(api, "sp.hosts", hostnames.getText());
        Ui.savePref(api, "sp.redirect", redirectTemplate.getText());
        Ui.savePref(api, "sp.wait", String.valueOf(collabWait.getValue()));
        Ui.savePref(api, "sp.delay", String.valueOf(delayMs.getValue()));
        Ui.savePref(api, "sp.budget", String.valueOf(budget.getValue()));
        Ui.savePrefBool(api, "sp.scope", onlyInScope.isSelected());
        Ui.savePrefBool(api, "sp.issues", reportIssues.isSelected());
    }

    private String statsText() {
        return "Assessed: " + assessed.get() + " | Internal reachable: " + reachableInternal.get() + " | Filter bypasses: "
                + bypasses.get() + " | Failures: " + failures.get();
    }

    /** Must be called on the EDT. */
    private void updateStats() {
        if (stats == null) return;
        stats.setText(statsText());
        int f = failures.get();
        failureStatus.setText(f == 0 ? "No failures." : f + " failure(s); last: " + lastFailure
                + " (details in Extensions > Errors)");
        failureStatus.setForeground(f == 0 ? stats.getForeground() : ERROR_RED);
    }

    /**
     * Records a failure that happened during a run: logged to Burp's error log with the target, the parameter and the
     * phase, counted, and shown under the settings.
     */
    void failure(String phase, String target, String param, Throwable t, String message) {
        failures.incrementAndGet();
        String what = phase + " · " + target + (param == null ? "" : " (" + param + ")");
        lastFailure = what;
        String text = TAB + ": " + phase + " failed — target " + target + (param == null ? "" : ", parameter " + param)
                + ": " + (message != null ? message : String.valueOf(t));
        if (t != null) api.logging().logToError(text, t);
        else api.logging().logToError(text);
        Ui.later(this::updateStats);
    }

    // ------------------------------------------------------------------ settings snapshot

    /** Settings read once on the EDT when an assessment starts, so the worker never touches Swing components. */
    record Settings(List<String> targets, Set<String> internalNames, String redirectTemplate, int waitSeconds,
                    int delayMs, int budget, boolean onlyInScope, boolean reportIssues,
                    List<String> invalidTargets, String redirectProblem) {}

    /** Must be called on the EDT. */
    private Settings snapshot() {
        List<String> bad = new ArrayList<>(Targets.invalidTargets(targets.getText()));
        bad.addAll(Targets.invalidHostnames(hostnames.getText()));
        return new Settings(Targets.targetList(targets.getText(), hostnames.getText()),
                Targets.internalNames(hostnames.getText()), redirectTemplate.getText(),
                (Integer) collabWait.getValue(), (Integer) delayMs.getValue(), (Integer) budget.getValue(),
                onlyInScope.isSelected(), reportIssues.isSelected(),
                List.copyOf(bad), Targets.redirectProblem(redirectTemplate.getText()));
    }

    // ------------------------------------------------------------------ engine

    /** One probe: the request/response, its elapsed time and the normalised sample. */
    record Probe(String url, HttpRequestResponse rr, Sample sample) {}

    /** A reachability-map entry. */
    record Entry(String url, Url parsed, Outcome outcome, Probe probe) {}

    /** State of one assessment (one worker thread). */
    private final class Run {
        final HttpRequest base;
        final ParsedHttpParameter param;
        final Settings s;
        int sent;
        String phase = "Step 0";

        Run(HttpRequest base, ParsedHttpParameter param, Settings s) {
            this.base = base;
            this.param = param;
            this.s = s;
        }

        boolean budgetLeft() {
            return sent < s.budget();
        }

        String label() {
            return paramLabel(param);
        }

        Probe probe(String url) {
            return probe(url, null);
        }

        /** {@code inner}: the target behind a redirector URL, also removed from the body before comparison. */
        Probe probe(String url, String inner) {
            Url u = Targets.parse(url);
            HttpRequest req = Net.withParamValue(base, param, url);
            sent++;
            long t0 = System.nanoTime();
            HttpRequestResponse rr = Net.send(api, req);
            long ms = (System.nanoTime() - t0) / 1_000_000L;
            if (s.delayMs() > 0) Workers.sleep(s.delayMs());
            if (!Net.ok(rr)) return new Probe(url, rr, null);
            String body = Oracle.normalize(Net.body(rr), url, u == null ? null : u.host(), u == null ? null : u.hostPort());
            Url in = inner == null ? null : Targets.parse(inner);
            if (in != null) body = Oracle.normalize(body, inner, in.host(), in.hostPort());
            return new Probe(url, rr, new Sample(Net.status(rr), body, ms));
        }

        void row(String step, String target, Probe p, String result, Color color, LinkedHashMap<String, HttpRequestResponse> extra) {
            ResultsTable t = table;
            if (t == null) {
                api.logging().logToError(TAB + ": results table not ready; row dropped: " + step + " " + target + " " + result);
                return;
            }
            LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
            if (p != null && p.rr() != null) m.put("Probe", p.rr());
            if (extra != null) m.putAll(extra);
            String resp = p == null ? "—" : p.sample() == null ? "no response"
                    : p.sample().status() + " / " + Net.length(p.rr()) + "b / " + p.sample().ms() + " ms";
            t.add(new Object[]{counter.incrementAndGet(), label(), step, target, resp, result, base.method() + " " + base.url()}, color, m);
        }

        /** A failure inside the run: logged with context, counted, and shown as a row so the map is never silently short. */
        void failed(String target, Throwable t) {
            failure(phase, target, label() + " of " + base.method() + " " + base.url(), t, null);
            row(phase, target, null, "ERROR · " + phase + " failed for this target: " + t
                    + " (details in Extensions > Errors)", ResultsTable.YELLOW, null);
        }
    }

    /** Runs one assessment. Called on the worker pool only (it sends requests and waits for Collaborator). */
    void assess(HttpRequest base, ParsedHttpParameter param, Settings s) {
        Run run = new Run(base, param, s);
        assessed.incrementAndGet();
        try {
            if (s.onlyInScope() && !api.scope().isInScope(base.url())) {
                run.row("Step 0", "—", null, "UNVERIFIABLE · the request is out of scope (untick \"Only assess in-scope requests\" to allow it)", null, null);
                return;
            }
            CollaboratorClient c = client;
            CollabPoller cp = poller;
            if (c == null || cp == null) {
                run.row("Step 0", "—", null, "UNVERIFIABLE · Burp Collaborator is not available (" + collabError
                        + "). SSRF-Pivot needs it to prove the fetch. " + COLLAB_HELP, ResultsTable.YELLOW, null);
                return;
            }

            // Step 0: prove the server fetches the parameter.
            run.phase = "Step 0 Collaborator payload";
            CollaboratorPayload payload = c.generatePayload();
            String oast = payload.toString();
            String okUrl = "http://" + oast + "/";
            CollabPoller.Waiter waiter = cp.register(String.valueOf(payload.id()), oast);
            run.phase = "Step 0 confirmation probe";
            Probe confirm = run.probe(okUrl);
            run.phase = "Step 0 Collaborator polling";
            CollabPoller.Result polled = cp.await(waiter, s.waitSeconds());
            if (polled.error() != null) {
                failure(run.phase, okUrl, run.label() + " of " + base.method() + " " + base.url(), null, polled.error());
                run.row("Step 0", okUrl, confirm, "UNVERIFIABLE · " + polled.error() + ": the fetch could not be checked, "
                        + "no map was built (details in Extensions > Errors)", ResultsTable.YELLOW, null);
                return;
            }
            if (!polled.found()) {
                run.row("Step 0", okUrl, confirm, "UNVERIFIABLE · no Collaborator interaction within " + s.waitSeconds()
                        + " s: the server did not fetch this parameter (or egress is blocked). No map was built.", null, null);
                return;
            }
            run.row("Step 0", okUrl, confirm, "CONFIRMED-OUTBOUND · Collaborator interaction: " + String.join(", ", polled.kinds()), null, null);
            if (confirm.sample() == null) {
                run.row("Step 1", "—", null, "UNKNOWN · the application gave no response to the confirmed fetch; no oracle", null, null);
                return;
            }

            // Step 1: response oracle.
            run.phase = "Step 1 baselines";
            String closedUrl = "http://" + c.generatePayload().toString() + ":1/";
            String invalidUrl = "http://" + Text.rand(12) + ".invalid/";
            Probe closedP = run.probe(closedUrl);
            Probe invalidP = run.probe(invalidUrl);
            Oracle oracle = new Oracle(confirm.sample(), closedP.sample(), invalidP.sample());
            LinkedHashMap<String, HttpRequestResponse> bl = new LinkedHashMap<>();
            if (closedP.rr() != null) bl.put("Baseline: closed port", closedP.rr());
            if (invalidP.rr() != null) bl.put("Baseline: unresolvable host", invalidP.rr());
            run.row("Step 1", "oracle", confirm, "BASELINES · " + oracle.describe(), null, bl);
            if (oracle.blind) {
                run.row("Step 1", "—", null, "UNKNOWN · the response does not distinguish a successful fetch from a refused one; "
                        + "the reachability map cannot be built from responses (blind SSRF).", null, null);
                return;
            }

            // Step 2: reachability map.
            run.phase = "Step 2 map";
            if (!s.invalidTargets().isEmpty())
                run.row("Step 2 map", "—", null, "SKIPPED · " + s.invalidTargets().size() + " line(s) of the target / host-name "
                        + "lists are not valid http(s) targets and were not probed: " + shortList(s.invalidTargets()), ResultsTable.YELLOW, null);
            List<Entry> map = new ArrayList<>();
            boolean truncated = false;
            for (String t : s.targets()) {
                if (!run.budgetLeft()) { truncated = true; break; }
                try {
                    run.phase = "Step 2 probe";
                    Url u = Targets.parse(t);
                    Probe p = run.probe(t);
                    run.phase = "Step 2 classification";
                    Outcome o = confirmReachable(run, oracle, t, null, oracle.classify(p.sample()));
                    Entry e = new Entry(t, u, o, p);
                    map.add(e);
                    boolean internal = Targets.isInternal(u.host(), s.internalNames());
                    Color color = o.reach() == Reach.REACHABLE && internal ? ResultsTable.RED : null;
                    run.row("Step 2 map", t, p, o.label(), color, baselines(confirm, closedP, invalidP));
                    if (o.reach() == Reach.REACHABLE && internal) reportReachable(run, e, null, confirm, closedP);
                } catch (RuntimeException ex) {
                    run.failed(t, ex);
                }
            }
            if (truncated) run.row("Step 2 map", "—", null, "UNKNOWN · request budget (" + s.budget() + ") exhausted; remaining targets not probed", null, null);

            // Step 3: filter consistency on equivalent notations of refused addresses.
            run.phase = "Step 3 filter";
            filterConsistency(run, oracle, map, confirm, closedP, invalidP);

            run.phase = "map issue";
            reportMap(run, map, confirm, closedP, invalidP);
        } catch (Throwable t) {
            failure("assessment (" + run.phase + ")", base.method() + " " + base.url(), run.label(), t, null);
            try {
                run.row(run.phase, "—", null, "ERROR · the assessment stopped during " + run.phase + ": " + t
                        + " (details in Extensions > Errors); the map above is incomplete", ResultsTable.YELLOW, null);
            } catch (RuntimeException e2) {
                api.logging().logToError(TAB + ": could not add the error row for " + base.url() + ": " + e2, e2);
            }
        } finally {
            Ui.later(this::updateStats);
        }
    }

    private static LinkedHashMap<String, HttpRequestResponse> baselines(Probe ok, Probe closed, Probe invalid) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (ok != null && ok.rr() != null) m.put("Baseline: success (Collaborator)", ok.rr());
        if (closed != null && closed.rr() != null) m.put("Baseline: closed port", closed.rr());
        if (invalid != null && invalid.rr() != null) m.put("Baseline: unresolvable host", invalid.rr());
        return m;
    }

    private void filterConsistency(Run run, Oracle oracle, List<Entry> map, Probe ok, Probe closedP, Probe invalidP) {
        // Group the targets the application's filter refused by address (canonical dotted quad).
        LinkedHashMap<String, List<Entry>> byAddress = new LinkedHashMap<>();
        for (Entry e : map) {
            if (e.outcome().reach() != Reach.FILTERED || !e.outcome().appFilter() || e.parsed() == null) continue;
            long ip = Targets.ipv4(e.parsed().host());
            if (ip < 0) continue;
            byAddress.computeIfAbsent(Targets.dotted(ip), k -> new ArrayList<>()).add(e);
        }
        String template = run.s.redirectTemplate();
        boolean redirectorSet = template != null && !template.isBlank();
        String redirectNote = "";
        if (run.s.redirectProblem() != null) {
            run.row("Step 3 filter", "redirector", null, "SKIPPED · redirector phase skipped: " + run.s.redirectProblem()
                    + " (template: " + template.trim() + "); redirect bypasses were not tested. Fix the template in the "
                    + TAB + " tab.", ResultsTable.YELLOW, null);
            redirectNote = " · redirect bypass not tested (invalid redirector template)";
        } else if (!redirectorSet) {
            redirectNote = " · redirect bypass not tested (no redirector template set)";
        }
        for (var group : byAddress.entrySet()) {
            List<Entry> entries = group.getValue();
            Entry first = entries.get(0);
            try {
                long ip = Targets.ipv4(first.parsed().host());
                List<String[]> variants = new ArrayList<>();
                for (Targets.Notation n : Targets.notations(ip))
                    if (!n.host().equals(first.parsed().host())) variants.add(new String[]{n.label(), first.parsed().withHost(n.host()), null});
                String red = Targets.redirect(template, first.url());
                if (red != null) variants.add(new String[]{"redirect via your redirector", red, first.url()});

                String[] passing = null;
                Entry passed = null;
                int tried = 0;
                for (String[] v : variants) {
                    if (!run.budgetLeft()) break;
                    tried++;
                    Probe p = run.probe(v[1], v[2]);
                    Outcome o = oracle.classify(p.sample());
                    if (o.reach() == Reach.REACHABLE || o.reach() == Reach.CLOSED) {
                        passing = v;
                        passed = new Entry(v[1], Targets.parse(v[1]), o, p);
                        break;
                    }
                }
                if (passing == null) {
                    if (tried < variants.size())
                        run.row("Step 3 filter", group.getKey(), null, "UNKNOWN · request budget exhausted: only " + tried + " of "
                                + variants.size() + " equivalent notation(s) of " + group.getKey() + " were tried (all refused)"
                                + redirectNote, null, null);
                    else
                        run.row("Step 3 filter", group.getKey(), null, "FILTER CONSISTENT · " + tried + " equivalent notation(s) of "
                                + group.getKey() + " were all refused" + redirectNote, ResultsTable.GREEN, null);
                    continue;
                }
                bypasses.incrementAndGet();
                boolean internal = Targets.isInternal(first.parsed().host(), run.s.internalNames());
                recordBypass(run, oracle, first, passing[0], passed, internal, ok, closedP, invalidP);
                reportInconsistent(run, group.getKey(), first, passing[0], passed);

                // Apply the notation that got through to the other refused targets of the same address.
                boolean viaRedirect = passing[2] != null;
                for (int i = 1; i < entries.size(); i++) {
                    Entry e = entries.get(i);
                    if (!run.budgetLeft()) {
                        run.row("Step 3 filter", group.getKey(), null, "UNKNOWN · request budget exhausted: " + (entries.size() - i)
                                + " other refused target(s) of " + group.getKey() + " were not retried with " + passing[0], null, null);
                        break;
                    }
                    String url = viaRedirect ? Targets.redirect(template, e.url()) : e.parsed().withHost(Targets.parse(passing[1]).host());
                    if (url == null) {
                        run.row("Step 3 filter", e.url(), null, "SKIPPED · could not build the " + passing[0] + " URL for this target", null, null);
                        continue;
                    }
                    Probe p = run.probe(url, viaRedirect ? e.url() : null);
                    Outcome o = oracle.classify(p.sample());
                    recordBypass(run, oracle, e, passing[0], new Entry(url, Targets.parse(url), o, p), internal, ok, closedP, invalidP);
                }
            } catch (RuntimeException ex) {
                run.failed(group.getKey(), ex);
            }
        }
    }

    private void recordBypass(Run run, Oracle oracle, Entry blocked, String notation, Entry passed, boolean internal,
                              Probe ok, Probe closedP, Probe invalidP) {
        Outcome o = confirmReachable(run, oracle, passed.url(), inner(passed, blocked), passed.outcome());
        boolean reach = o.reach() == Reach.REACHABLE;
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (blocked.probe().rr() != null) m.put("Refused: " + blocked.url(), blocked.probe().rr());
        m.putAll(baselines(ok, closedP, invalidP));
        String verdict = o.reach() == Reach.REACHABLE || o.reach() == Reach.CLOSED
                ? "FILTER BYPASS (" + notation + ") · " + blocked.url() + " is refused, this spelling is " + o.label()
                : "no bypass (" + notation + ") · " + o.label();
        run.row("Step 3 filter", passed.url(), passed.probe(), verdict,
                reach && internal ? ResultsTable.RED : (o.reach() == Reach.CLOSED || reach) ? ResultsTable.ORANGE : null, m);
        if (reach && internal) reportReachable(run, new Entry(passed.url(), passed.parsed(), o, passed.probe()), blocked, ok, closedP);
    }

    /** The target behind a redirector probe (when the probe's host differs from the refused target's address). */
    private static String inner(Entry passed, Entry blocked) {
        if (passed.parsed() == null || blocked.parsed() == null) return null;
        return Targets.ipv4(passed.parsed().host()) == Targets.ipv4(blocked.parsed().host()) ? null : blocked.url();
    }

    /** Repeats a REACHABLE probe once; the verdict becomes UNKNOWN when it does not reproduce. */
    private static Outcome confirmReachable(Run run, Oracle oracle, String url, String inner, Outcome first) {
        if (first.reach() != Reach.REACHABLE) return first;
        if (!run.budgetLeft()) return new Outcome(Reach.UNKNOWN, "REACHABLE once; not repeated (budget exhausted)", false);
        Outcome again = oracle.classify(run.probe(url, inner).sample());
        return again.reach() == Reach.REACHABLE ? first
                : new Outcome(Reach.UNKNOWN, "unstable: REACHABLE, then " + again.reach() + " on a repeat", false);
    }

    // ------------------------------------------------------------------ issues

    private static final String Q = "\\\\?\"";   // a quote, possibly JSON-escaped when the app wraps the fetched body
    private static final Pattern SIGNATURES = Pattern.compile("(?m)(^|\\\\n)(ami-id|instance-id|local-ipv4|iam/)\\b|" + Q + "AccessKeyId" + Q + "\\s*:|"
            + "-ERR (wrong number|unknown command)|-DENIED Redis|redis_version:|" + Q + "cluster_name" + Q + "\\s*:|" + Q + "ApiVersion" + Q + "\\s*:|"
            + "SSH-\\d\\.\\d+-|" + Q + "droplet_id" + Q + "\\s*:");

    static String signature(String body) {
        if (body == null) return null;
        Matcher m = SIGNATURES.matcher(body);
        return m.find() ? m.group() : null;
    }

    /** Adds a confirmed finding to the site map; a failure (e.g. Burp Community) is logged and counted. */
    private void addIssue(Run run, String target, java.util.function.Supplier<AuditIssue> issue) {
        try {
            api.siteMap().add(issue.get());
        } catch (RuntimeException e) {
            failure("issue insertion", target, run.label() + " of " + run.base.method() + " " + run.base.url(), e,
                    "could not add the issue to the site map (Burp issues need Burp Suite Professional; the result is "
                            + "still in the " + TAB + " table)");
        }
    }

    private void reportReachable(Run run, Entry e, Entry refused, Probe ok, Probe closedP) {
        reachableInternal.incrementAndGet();
        if (!run.s.reportIssues()) return;
        String sig = signature(Net.body(e.probe().rr()));
        boolean meta = e.parsed() != null && Targets.isMetadata(e.parsed().host());
        String what = meta ? "the cloud instance-metadata service" : "an internal address";
        String detail = "The fetch parameter <b>" + Text.html(paramLabel(run.param)) + "</b> of <b>" + Text.html(run.base.method() + " " + run.base.url())
                + "</b> was first confirmed to make outbound requests (Burp Collaborator interaction). Pointed at <b>"
                + Text.html(e.url()) + "</b> (" + what + ") the application returned a response classified <b>REACHABLE</b>: "
                + Text.html(e.outcome().note()) + ". The response differs from the closed-port and unresolvable-host baselines "
                + "and was reproduced on a repeat request."
                + (sig != null ? "<br><br>The response contains the service signature " + Issues.code(sig) + "." : "")
                + (refused != null ? "<br><br>The canonical spelling <b>" + Text.html(refused.url()) + "</b> is refused by the "
                + "application's URL filter; this spelling of the same address is not." : "")
                + "<br><br>Evidence: the probe, the success baseline and the closed-port baseline.";
        addIssue(run, e.url(), () -> Issues.issue(
                meta ? "SSRF reaches the instance-metadata service (SSRF-Pivot)" : "SSRF reaches an internal service (SSRF-Pivot)",
                detail,
                "Fetch only URLs whose host is on a strict allow-list, resolve the host once and connect to that exact "
                        + "address, reject private, loopback and link-local addresses after resolution, disable redirects (or "
                        + "re-validate every hop), and block the instance-metadata address on the network (IMDSv2 / hop limit 1).",
                "Server-side request forgery lets an attacker use the server as a proxy into networks it can reach: "
                        + "internal admin interfaces, databases and caches without authentication, and the cloud metadata service, "
                        + "which hands out temporary credentials for the instance role.",
                e.probe().rr(), AuditIssueSeverity.HIGH, sig != null ? AuditIssueConfidence.CERTAIN : AuditIssueConfidence.FIRM,
                e.probe().rr(), ok == null ? null : ok.rr(), closedP == null ? null : closedP.rr(),
                refused == null ? null : refused.probe().rr()));
    }

    private void reportInconsistent(Run run, String address, Entry refused, String notation, Entry passed) {
        if (!run.s.reportIssues()) return;
        String detail = "The application's URL filter refuses <b>" + Text.html(refused.url()) + "</b> (" + Text.html(refused.outcome().note())
                + ") but lets <b>" + Text.html(passed.url()) + "</b> through — the same address " + Issues.code(address) + " written as <b>"
                + Text.html(notation) + "</b>. The fetch with this spelling was classified <b>" + Text.html(passed.outcome().label())
                + "</b>, i.e. the request left the filter and reached the network stack."
                + "<br><br>The filter compares the URL text instead of the address the fetcher will connect to, so any refused "
                + "internal address can be reached with an equivalent notation.";
        addIssue(run, passed.url(), () -> Issues.issue(
                "SSRF URL filter is inconsistent (SSRF-Pivot)",
                detail,
                "Parse the URL with the same library that performs the fetch, resolve the host, and validate the resulting IP "
                        + "address (not the host string) against an allow-list; then connect to that validated address.",
                "Deny-lists that match URL text are bypassed by alternative IPv4 notations (decimal, hex, octal, short form, "
                        + "IPv4-mapped IPv6) that URL parsers and resolvers accept as the same address.",
                passed.probe().rr(), AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM,
                refused.probe().rr(), passed.probe().rr()));
    }

    private void reportMap(Run run, List<Entry> map, Probe ok, Probe closedP, Probe invalidP) {
        if (!run.s.reportIssues() || map.isEmpty()) return;
        List<String> items = new ArrayList<>();
        for (Entry e : map) items.add(Issues.code(e.url()) + " — <b>" + e.outcome().reach() + "</b>"
                + (e.outcome().appFilter() ? " (application filter)" : "") + ": " + Text.html(e.outcome().note()));
        String detail = "Reachability map for the fetch parameter <b>" + Text.html(paramLabel(run.param)) + "</b> of <b>"
                + Text.html(run.base.method() + " " + run.base.url()) + "</b>, whose outbound fetch was confirmed with Burp Collaborator. Each target was "
                + "classified against baselines for a successful fetch, a closed port and an unresolvable host:"
                + Issues.ul(items) + "See the SSRF-Pivot tab for the request and response of every probe.";
        addIssue(run, "reachability map", () -> Issues.issue("SSRF reachability map (SSRF-Pivot)", detail,
                "Restrict server-side fetches to an allow-list of hosts and validate the resolved address.",
                "This informational issue records what the server can reach through the fetch parameter, for the report.",
                ok.rr(), AuditIssueSeverity.INFORMATION, AuditIssueConfidence.FIRM,
                ok.rr(), closedP == null ? null : closedP.rr(), invalidP == null ? null : invalidP.rr()));
    }

    // ------------------------------------------------------------------ context menu

    /** Fetch-parameter candidates of a request: URL-like first; any query parameter when none looks like a URL. */
    static List<ParsedHttpParameter> candidates(HttpRequest req) {
        List<ParsedHttpParameter> likely = new ArrayList<>(), other = new ArrayList<>();
        Set<String> seen = new java.util.HashSet<>();
        for (ParsedHttpParameter p : req.parameters()) {
            if (!supported(req, p) || !seen.add(p.type() + ":" + p.name())) continue;
            if (Targets.candidate(p.name(), p.value())) likely.add(p);
            else if (p.type() != HttpParameterType.JSON) other.add(p);
        }
        List<ParsedHttpParameter> out = likely.isEmpty() ? other : likely;
        return out.size() > 8 ? out.subList(0, 8) : out;
    }

    /**
     * Parameters whose value can be replaced by a URL while the request stays well-formed: query parameters, fields of
     * an application/x-www-form-urlencoded body, and JSON string values (top-level or nested). The request is replayed
     * with its own method and body; Montoya re-computes Content-Length.
     */
    static boolean supported(HttpRequest req, ParsedHttpParameter p) {
        return switch (p.type()) {
            case URL -> true;
            case BODY -> req.contentType() == burp.api.montoya.http.message.ContentType.URL_ENCODED;
            case JSON -> jsonString(req, p);
            default -> false;
        };
    }

    /** True when the JSON value is a string (its value starts right after a quote), so a URL keeps the JSON valid. */
    static boolean jsonString(HttpRequest req, ParsedHttpParameter p) {
        int start = p.valueOffsets().startIndexInclusive();
        byte[] raw = req.toByteArray().getBytes();
        return start > 0 && start <= raw.length && raw[start - 1] == '"';
    }

    static String paramLabel(ParsedHttpParameter p) {
        return Targets.paramLabel(p.name(), p.type().name());
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            HttpRequestResponse rr = null;
            ParsedHttpParameter chosen = null;
            if (event.messageEditorRequestResponse().isPresent()) {
                var ed = event.messageEditorRequestResponse().get();
                rr = ed.requestResponse();
                if (ed.selectionOffsets().isPresent() && rr != null && rr.request() != null) {
                    int at = ed.selectionOffsets().get().startIndexInclusive();
                    for (ParsedHttpParameter p : rr.request().parameters())
                        if (supported(rr.request(), p) && at >= p.nameOffsets().startIndexInclusive()
                                && at <= p.valueOffsets().endIndexExclusive()) { chosen = p; break; }
                }
            } else if (!event.selectedRequestResponses().isEmpty()) {
                rr = event.selectedRequestResponses().get(0);
            }
            if (rr == null || rr.request() == null) return List.of();
            HttpRequest req = rr.request();
            List<ParsedHttpParameter> params = chosen != null ? List.of(chosen) : candidates(req);
            if (params.isEmpty()) return List.of();
            boolean ready = client != null && poller != null;
            List<Component> items = new ArrayList<>();
            for (ParsedHttpParameter p : params) {
                JMenuItem item = new JMenuItem(MENU + " (" + paramLabel(p) + ")");
                item.setEnabled(ready);
                item.setToolTipText(ready ? "Resends this " + req.method() + " request once per probe with only this value replaced."
                        : "Disabled: Burp Collaborator is unavailable (" + collabError + "). " + COLLAB_HELP);
                item.addActionListener(e -> {
                    if (client == null || poller == null) {
                        showCollaboratorState();
                        return;
                    }
                    Settings s = snapshot();
                    saveSettings();
                    Workers.run(api, pool, () -> assess(req, p, s));
                });
                items.add(item);
            }
            return items;
        }
    }
}
