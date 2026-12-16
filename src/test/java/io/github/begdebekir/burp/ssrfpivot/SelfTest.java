package io.github.begdebekir.burp.ssrfpivot;

import io.github.begdebekir.burp.ssrfpivot.Oracle.Outcome;
import io.github.begdebekir.burp.ssrfpivot.Oracle.Reach;
import io.github.begdebekir.burp.ssrfpivot.Oracle.Sample;
import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

/** Offline unit tests of the pure logic: URL parsing, IPv4 notations, internal-address test, target lists, the
 *  response oracle and service signatures. Request-level behaviour is covered by the end-to-end test. */
public final class SelfTest {

    public static void main(String[] args) {
        // ---- URL parsing
        Targets.Url u = Targets.parse("http://127.0.0.1:6379/info?x=1");
        T.eq("host", "127.0.0.1", u.host());
        T.eq("port", 6379, u.port());
        T.check("explicit port", u.explicitPort());
        T.eq("path", "/info?x=1", u.path());
        T.eq("withHost keeps port and path", "http://2130706433:6379/info?x=1", u.withHost("2130706433"));
        Targets.Url d = Targets.parse("https://Example.COM");
        T.eq("default https port", 443, d.port());
        T.eq("host lower-cased", "example.com", d.host());
        T.eq("empty path becomes /", "/", d.path());
        T.eq("no explicit port in rebuilt URL", "https://example.com/", d.toString());
        Targets.Url v6 = Targets.parse("http://[::ffff:7f00:1]:8080/");
        T.eq("IPv6 literal host keeps brackets", "[::ffff:7f00:1]", v6.host());
        T.eq("IPv6 literal port", 8080, v6.port());
        T.eq("userinfo stripped", "10.0.0.1", Targets.parse("http://user:pw@10.0.0.1/").host());
        T.check("gopher is rejected", Targets.parse("gopher://127.0.0.1:6379/_x") == null);
        T.check("file is rejected", Targets.parse("file:///etc/passwd") == null);
        T.check("relative is rejected", Targets.parse("/just/a/path") == null);
        T.check("bad port is rejected", Targets.parse("http://h:99999/") == null);

        // ---- IPv4 under inet_aton rules
        long lo = Targets.ipv4("127.0.0.1");
        T.eq("dotted quad", 0x7f000001L, lo);
        T.eq("decimal integer", lo, Targets.ipv4("2130706433"));
        T.eq("hex integer", lo, Targets.ipv4("0x7f000001"));
        T.eq("octal dotted", lo, Targets.ipv4("0177.0.0.01"));
        T.eq("hex dotted", lo, Targets.ipv4("0x7f.0x0.0x0.0x1"));
        T.eq("short form 127.1", lo, Targets.ipv4("127.1"));
        T.eq("three-part form", lo, Targets.ipv4("127.0.1"));
        T.eq("IPv4-mapped IPv6 (hex words)", lo, Targets.ipv4("[::ffff:7f00:1]"));
        T.eq("IPv4-mapped IPv6 (dotted)", lo, Targets.ipv4("[::ffff:127.0.0.1]"));
        T.eq("trailing dot", lo, Targets.ipv4("127.0.0.1."));
        T.eq("hostname is not an IP", -1L, Targets.ipv4("example.com"));
        T.eq("octet > 255 is invalid", -1L, Targets.ipv4("256.0.0.1"));
        T.eq("bad octal digit is invalid", -1L, Targets.ipv4("08.0.0.1"));
        T.eq("too many parts", -1L, Targets.ipv4("1.2.3.4.5"));
        T.eq("::1 is not IPv4", -1L, Targets.ipv4("[::1]"));
        T.eq("dotted round trip", "169.254.169.254", Targets.dotted(Targets.ipv4("169.254.169.254")));
        T.check("dotted quad recognised", Targets.isDottedQuad("10.0.0.1"));
        T.check("decimal is not the canonical spelling", !Targets.isDottedQuad("167772161"));

        // ---- notations: every spelling denotes the same address and differs from the canonical one
        for (String ip : List.of("127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1")) {
            long v = Targets.ipv4(ip);
            List<Targets.Notation> ns = Targets.notations(v);
            T.eq(ip + ": six notations", 6, ns.size());
            for (Targets.Notation n : ns) {
                T.eq(ip + " " + n.label() + " (" + n.host() + ") parses back", v, Targets.ipv4(n.host()));
                T.check(ip + " " + n.label() + " differs from canonical", !n.host().equals(ip));
                T.check(ip + " " + n.label() + " forms a valid URL", Targets.parse("http://" + n.host() + ":81/") != null);
            }
        }
        T.eq("short form of metadata", "169.16689662", Targets.notations(Targets.ipv4("169.254.169.254")).get(4).host());
        T.eq("short form of loopback", "127.1", Targets.notations(lo).get(4).host());

        // ---- internal addresses
        T.check("loopback internal", Targets.isInternal("127.0.0.1", Set.of()));
        T.check("decimal loopback internal", Targets.isInternal("2130706433", Set.of()));
        T.check("metadata internal", Targets.isInternal("169.254.169.254", Set.of()));
        T.check("10/8 internal", Targets.isInternal("10.1.2.3", Set.of()));
        T.check("172.16/12 internal", Targets.isInternal("172.31.0.1", Set.of()));
        T.check("172.32 not internal", !Targets.isInternal("172.32.0.1", Set.of()));
        T.check("192.168 internal", Targets.isInternal("192.168.0.1", Set.of()));
        T.check("CGNAT 100.64/10 internal", Targets.isInternal("100.64.0.1", Set.of()));
        T.check("public IP not internal", !Targets.isInternal("8.8.8.8", Set.of()));
        T.check("[::1] internal", Targets.isInternal("[::1]", Set.of()));
        T.check("mapped loopback internal", Targets.isInternal("[::ffff:7f00:1]", Set.of()));
        T.check("single-label name internal", Targets.isInternal("jenkins", Set.of()));
        T.check(".internal internal", Targets.isInternal("metadata.google.internal", Set.of()));
        T.check("public name not internal", !Targets.isInternal("example.com", Set.of()));
        T.check("declared name internal", Targets.isInternal("git.example.com", Set.of("git.example.com")));
        T.check("metadata address recognised", Targets.isMetadata("169.254.169.254"));
        T.check("metadata in hex recognised", Targets.isMetadata("0xa9fea9fe"));
        T.check("loopback is not metadata", !Targets.isMetadata("127.0.0.1"));

        // ---- target lists
        List<String> tl = Targets.targetList(Targets.DEFAULT_TARGETS, "# c\njenkins.corp.local\nhttp://git.lan:3000/\n");
        T.check("default list is modest", tl.size() >= 8 && tl.size() <= 14);
        T.check("default list has metadata", tl.contains("http://169.254.169.254/latest/meta-data/"));
        T.check("default list has loopback redis", tl.contains("http://127.0.0.1:6379/"));
        T.check("host name becomes a URL", tl.contains("http://jenkins.corp.local/"));
        T.check("URL in host list kept", tl.contains("http://git.lan:3000/"));
        T.check("every default target is internal", tl.stream().allMatch(t -> Targets.isInternal(Targets.parse(t).host(), Set.of())));
        T.eq("invalid lines dropped", List.of("http://a.b/"), Targets.targetList("gopher://x/\nnot a url\nhttp://a.b/\nhttp://a.b/", ""));
        T.eq("internal names", Set.of("jenkins.corp.local", "git.lan"), Targets.internalNames("jenkins.corp.local\nhttp://git.lan:3000/\n# x"));

        // ---- redirector template
        T.eq("redirect template expands", "https://r.example/?to=http%3A%2F%2F127.0.0.1%3A6379%2F",
                Targets.redirect("https://r.example/?to={target}", "http://127.0.0.1:6379/"));
        T.check("blank template unused", Targets.redirect("  ", "http://x/") == null);
        T.check("template without placeholder unused", Targets.redirect("https://r.example/", "http://x/") == null);

        // ---- fetch-parameter candidates
        T.check("url name", Targets.candidate("url", "x"));
        T.check("image_url name", Targets.candidate("image_url", ""));
        T.check("URL value", Targets.candidate("q", "https%3A%2F%2Fexample.com%2F"));
        T.check("plain search term is not a candidate", !Targets.candidate("q", "shoes"));
        T.check("page number is not a candidate", !Targets.candidate("page", "2"));
        T.check("JSON-escaped URL value is a candidate", Targets.candidate("q", "https:\\/\\/example.com\\/a.png"));
        T.eq("query label", "url", Targets.paramLabel("url", "URL"));
        T.eq("form body label", "url, form body", Targets.paramLabel("url", "BODY"));
        T.eq("JSON body label", "url, JSON body", Targets.paramLabel("url", "JSON"));
        // A URL placed into a JSON string keeps the document valid (Net.encodeFor escapes for JSON).
        String jsonUrl = "http://127.0.0.1:6379/a\"b\\c";
        String doc = "{\"source\":{\"url\":\"" + io.github.begdebekir.burp.common.Net.encodeFor(
                burp.api.montoya.http.message.params.HttpParameterType.JSON, jsonUrl) + "\"},\"title\":\"keep\"}";
        Object parsed = io.github.begdebekir.burp.common.MiniJson.tryParse(doc);
        T.check("JSON stays valid after replacement", parsed != null);
        T.eq("JSON value round-trips", jsonUrl, String.valueOf(io.github.begdebekir.burp.common.MiniJson.asObject(
                io.github.begdebekir.burp.common.MiniJson.asObject(parsed).get("source")).get("url")));

        // ---- normalisation removes every spelling of the echoed target
        String echoed = "{\"error\":\"connection refused\",\"url\":\"http:\\/\\/10.0.0.1:8080\\/\"} 10.0.0.1:8080 http%3A%2F%2F10.0.0.1%3A8080%2F";
        String n = Oracle.normalize(echoed, "http://10.0.0.1:8080/", "10.0.0.1", "10.0.0.1:8080");
        T.check("normalised body has no target", !n.contains("10.0.0.1"));
        T.check("normalised body keeps the error", n.contains("connection refused"));

        // ---- oracle
        Sample ok = new Sample(200, "{\"status\":\"ok\",\"content\":\"<html><body>q8x2k4m1z9w3v7b5n6c0</body></html>\"}", 20);
        Sample refused = new Sample(502, "{\"error\":\"connection refused\",\"url\":\"§\"}", 15);
        Sample unres = new Sample(502, "{\"error\":\"could not resolve host\",\"url\":\"§\"}", 12);
        Oracle o = new Oracle(ok, refused, unres);
        T.check("oracle is not blind", !o.blind);
        T.eq("timeout threshold", 1000L, o.timeoutMs);
        T.eq("closed probe", Reach.CLOSED, o.classify(new Sample(502, "{\"error\":\"connection refused\",\"url\":\"§\"}", 14)).reach());
        T.eq("unresolvable probe = UNKNOWN", Reach.UNKNOWN, o.classify(new Sample(502, "{\"error\":\"could not resolve host\",\"url\":\"§\"}", 9)).reach());
        Outcome f = o.classify(new Sample(403, "{\"error\":\"URL not allowed: internal address\"}", 5));
        T.eq("filter probe", Reach.FILTERED, f.reach());
        T.check("filter probe is an app filter", f.appFilter());
        T.check("filter signature learned", o.filters.size() == 1);
        Outcome f2 = o.classify(new Sample(400, "{\"error\":\"nope\"}", 5));
        T.eq("unrecognised 400 is UNKNOWN", Reach.UNKNOWN, f2.reach());
        Outcome to = o.classify(new Sample(504, "{\"error\":\"timed out\"}", 1600));
        T.eq("slow probe is FILTERED", Reach.FILTERED, to.reach());
        T.check("timeout is not the app filter", !to.appFilter());
        T.eq("same as success = REACHABLE", Reach.REACHABLE,
                o.classify(new Sample(200, "{\"status\":\"ok\",\"content\":\"<html><body>a1b2c3d4e5f6g7h8i9j0</body></html>\"}", 30)).reach());
        T.eq("2xx with service content = REACHABLE", Reach.REACHABLE,
                o.classify(new Sample(200, "{\"status\":\"ok\",\"content\":\"-ERR unknown command 'GET'\"}", 25)).reach());
        T.eq("no response = UNKNOWN", Reach.UNKNOWN, o.classify(null).reach());

        // Allow-list app: the unresolvable baseline is itself the filter response.
        Oracle allow = new Oracle(ok, refused, new Sample(403, "{\"error\":\"URL not allowed\"}", 4));
        T.check("filter-like baseline becomes a filter signature", allow.unresolved == null && allow.filters.size() == 1);
        Outcome af = allow.classify(new Sample(403, "{\"error\":\"URL not allowed\"}", 4));
        T.check("allow-list refusal is FILTERED by the app", af.reach() == Reach.FILTERED && af.appFilter());

        // Blind app: success and closed look the same -> nothing is classified.
        Sample same = new Sample(200, "{\"queued\":true}", 10);
        Oracle blind = new Oracle(same, new Sample(200, "{\"queued\":true}", 11), new Sample(200, "{\"queued\":true}", 9));
        T.check("blind oracle detected", blind.blind);
        T.eq("blind oracle answers UNKNOWN", Reach.UNKNOWN, blind.classify(new Sample(200, "{\"queued\":true}", 9)).reach());
        T.check("blind description", blind.describe().startsWith("BLIND"));

        // App that returns 200 for errors with the message in the body.
        Oracle twoHundred = new Oracle(new Sample(200, "<p>Preview</p><div>Hello from example page with words</div>", 20),
                new Sample(200, "<p>Preview</p><div>Error: ECONNREFUSED §</div>", 10),
                new Sample(200, "<p>Preview</p><div>Error: ENOTFOUND §</div>", 10));
        T.eq("200-error app: refused probe CLOSED", Reach.CLOSED, twoHundred.classify(new Sample(200, "<p>Preview</p><div>Error: ECONNREFUSED §</div>", 8)).reach());
        T.eq("200-error app: other content REACHABLE", Reach.REACHABLE,
                twoHundred.classify(new Sample(200, "<p>Preview</p><div>{\"cluster_name\":\"x\",\"tagline\":\"You Know, for Search\"}</div>", 8)).reach());

        T.check("filterLike 403", Oracle.filterLike(new Sample(403, "nope", 1)));
        T.check("filterLike wording on 400", Oracle.filterLike(new Sample(400, "Host is not in the allow-list", 1)));
        T.check("connection refused is not filter-like", !Oracle.filterLike(refused));
        T.check("outcome label", f.label().startsWith("FILTERED (app filter)"));

        // ---- service signatures (raise confidence to CERTAIN)
        T.check("redis signature", SsrfPivotExtension.signature("-ERR unknown command 'GET', with args") != null);
        T.check("metadata JSON signature", SsrfPivotExtension.signature("{\"Code\":\"Success\",\"AccessKeyId\":\"ASIA\"}") != null);
        T.check("JSON-escaped metadata signature", SsrfPivotExtension.signature("{\"content\":\"{\\\"AccessKeyId\\\": \\\"ASIA\\\"}\"}") != null);
        T.check("escaped listing signature", SsrfPivotExtension.signature("{\"content\":\"ami-id\\ninstance-id\"}") != null);
        T.check("metadata listing signature", SsrfPivotExtension.signature("ami-id\ninstance-id\n") != null);
        T.check("no signature in a normal page", SsrfPivotExtension.signature("<html>hello</html>") == null);


        // ---- settings validation (inline error labels and skipped-phase rows)
        T.check("blank redirector is no problem (phase off)", Targets.redirectProblem("") == null && Targets.redirectProblem(null) == null);
        T.check("valid redirector has no problem", Targets.redirectProblem("https://r.example/?to={target}") == null);
        T.check("missing placeholder reported", String.valueOf(Targets.redirectProblem("https://r.example/?to=")).contains("{target}"));
        T.check("relative template reported", String.valueOf(Targets.redirectProblem("/go?to={target}")).contains("absolute"));
        T.check("gopher template reported", Targets.redirectProblem("gopher://r.example/{target}") != null);
        T.check("template with a space reported", Targets.redirectProblem("https://r.example/?to={target} x") != null);
        T.check("relative template unused by redirect()", Targets.redirect("/go?to={target}", "http://x/") == null);
        T.check("null template unused by redirect()", Targets.redirect(null, "http://x/") == null);
        T.eq("invalid target lines listed", List.of("127.0.0.1:8080", "gopher://127.0.0.1/"),
                Targets.invalidTargets("# comment\nhttp://127.0.0.1/\n127.0.0.1:8080\ngopher://127.0.0.1/\n\n"));
        T.check("default targets are all valid", Targets.invalidTargets(Targets.DEFAULT_TARGETS).isEmpty());
        T.eq("invalid host names listed", List.of("bad host"), Targets.invalidHostnames("# c\njenkins.corp.local\nbad host\nhttp://x.internal:8080/"));
        T.eq("short list caps at five", "a, b, c, d, e (+2 more)", SsrfPivotExtension.shortList(List.of("a", "b", "c", "d", "e", "f", "g")));

        // ---- descriptive name
        T.eq("extension name", "SSRF-Pivot \u2013 SSRF Reachability Mapper", SsrfPivotExtension.NAME);
        T.eq("tab name", "SSRF-Pivot", SsrfPivotExtension.TAB);
        T.check("poll interval at least 2 s", SsrfPivotExtension.POLL_MS >= 2000);

        collabPoller();

        T.done();
    }

    /** The shared Collaborator poller: one poll per interval for all waiters, bounded waits, failures, unload. */
    static void collabPoller() {
        try {
            // An interaction for a registered payload is found (the first poll runs as soon as a probe was sent).
            List<String> log = new CopyOnWriteArrayList<>();
            CollabPoller p = new CollabPoller(() -> List.of(new CollabPoller.Hit("abc", "DNS"), new CollabPoller.Hit("abc", "HTTP")),
                    300, e -> log.add(e.toString()));
            CollabPoller.Waiter w = p.register("abc", "abc.oast.test");
            long t0 = System.currentTimeMillis();
            CollabPoller.Result r = p.await(w, 5);
            T.check("poller: interaction found", r.found() && r.error() == null);
            T.eq("poller: kinds sorted and merged", List.of("DNS", "HTTP"), r.kinds());
            T.check("poller: found without waiting for the deadline", System.currentTimeMillis() - t0 < 2000);
            T.eq("poller: waiter removed after the wait", 0, p.waiting());
            // Matching by the payload host when the interaction id is the host's first label.
            CollabPoller.Waiter byHost = p.register("other-id", "abc.oast.test");
            T.check("poller: matched by payload host", p.await(byHost, 2).found());
            p.stop();

            // Two concurrent waiters share one poll per interval; a 0 s wait still gets one look after the probe.
            AtomicInteger calls = new AtomicInteger();
            CollabPoller shared = new CollabPoller(() -> { calls.incrementAndGet(); return List.of(); }, 400, e -> log.add(e.toString()));
            T.check("poller: 0 s wait still polls once", !shared.await(shared.register("zero", "zero.oast.test"), 0).found()
                    && shared.polls() >= 1);
            int before = shared.polls();
            CollabPoller.Waiter a = shared.register("a", "a.oast.test"), b = shared.register("b", "b.oast.test");
            List<CollabPoller.Result> results = new CopyOnWriteArrayList<>();
            Thread ta = new Thread(() -> results.add(shared.await(a, 2))), tb = new Thread(() -> results.add(shared.await(b, 2)));
            long s0 = System.currentTimeMillis();
            ta.start(); tb.start(); ta.join(10_000); tb.join(10_000);
            long elapsed = System.currentTimeMillis() - s0;
            int made = shared.polls() - before;
            T.check("poller: both waits ended, nothing found", results.size() == 2 && results.stream().noneMatch(CollabPoller.Result::found));
            T.check("poller: waits bounded (" + elapsed + " ms)", elapsed >= 1900 && elapsed < 2000 + 2 * 400 + 1000);
            T.check("poller: one shared poll per interval (" + made + " polls in " + elapsed + " ms)", made <= elapsed / 400 + 1);
            T.eq("poller: source called once per poll", shared.polls(), calls.get());
            shared.stop();

            // A failing poll ends the wait with the error and is reported to the error sink.
            List<String> errors = new CopyOnWriteArrayList<>();
            CollabPoller failing = new CollabPoller(() -> { throw new IllegalStateException("collaborator down"); }, 300, e -> errors.add(e.getMessage()));
            CollabPoller.Result fr = failing.await(failing.register("f", "f.oast.test"), 10);
            T.check("poller: poll failure ends the wait", !fr.found() && fr.error() != null && fr.error().contains("collaborator down"));
            T.check("poller: poll failure reported", errors.contains("collaborator down"));
            failing.stop();

            // stop() (extension unload) releases a long wait at once.
            CollabPoller slow = new CollabPoller(List::of, 300, e -> log.add(e.toString()));
            CollabPoller.Waiter sw = slow.register("s", "s.oast.test");
            List<CollabPoller.Result> sr = new CopyOnWriteArrayList<>();
            Thread st = new Thread(() -> sr.add(slow.await(sw, 60)));
            st.start();
            Thread.sleep(500);
            long u0 = System.currentTimeMillis();
            slow.stop();
            st.join(5000);
            T.check("poller: unload releases the waiter", sr.size() == 1 && !sr.get(0).found()
                    && String.valueOf(sr.get(0).error()).contains("unloading") && System.currentTimeMillis() - u0 < 1500);

            // A poll that never returns cannot hold a wait past the hard bound.
            CountDownLatch never = new CountDownLatch(1);
            CollabPoller stuck = new CollabPoller(() -> { never.await(); return List.of(); }, 100, e -> log.add(e.toString()));
            long h0 = System.currentTimeMillis();
            CollabPoller.Result hr = stuck.await(stuck.register("h", "h.oast.test"), 0);
            long held = System.currentTimeMillis() - h0;
            T.check("poller: hung poll bounded (" + held + " ms)", !hr.found() && held < 2 * 100 + CollabPoller.HARD_SLACK_MS + 1000);
            stuck.stop();
            T.check("poller: no unexpected errors", log.isEmpty());
        } catch (InterruptedException e) {
            T.check("poller tests interrupted", false);
        }
    }
}
