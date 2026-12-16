package io.github.begdebekir.burp.ssrfpivot;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure logic about targets: a small http(s) URL parser (no {@code java.net.URL}, nothing is resolved or connected),
 * IPv4 parsing with the lenient {@code inet_aton} rules most URL fetchers use, equivalent notations of one address,
 * the internal-address test and the default target list.
 */
final class Targets {
    private Targets() {}

    /** Default reachability targets: loopback on common service ports, instance metadata, RFC 1918 gateways. */
    static final String DEFAULT_TARGETS = String.join("\n",
            "# One http(s) URL per line. Only GET requests are made, through the application's fetch parameter.",
            "http://127.0.0.1/",
            "http://127.0.0.1:8080/",
            "http://127.0.0.1:6379/",
            "http://127.0.0.1:9200/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.0.1/",
            "http://192.168.1.1/") + "\n";

    /** A parsed http(s) URL. {@code host} keeps its brackets for IPv6 literals. */
    record Url(String scheme, String host, int port, boolean explicitPort, String path) {
        /** The same URL with another spelling of the host. */
        String withHost(String newHost) {
            return scheme + "://" + newHost + (explicitPort ? ":" + port : "") + path;
        }

        String hostPort() {
            return host + ":" + port;
        }

        @Override
        public String toString() {
            return withHost(host);
        }
    }

    /** Parses an absolute http/https URL; null when it is anything else. */
    static Url parse(String s) {
        if (s == null) return null;
        String t = s.trim();
        int sep = t.indexOf("://");
        if (sep <= 0) return null;
        String scheme = t.substring(0, sep).toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) return null;
        String rest = t.substring(sep + 3);
        int end = rest.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int i = rest.indexOf(c);
            if (i >= 0 && i < end) end = i;
        }
        String authority = rest.substring(0, end);
        String path = rest.substring(end);
        if (path.isEmpty()) path = "/";
        else if (path.charAt(0) != '/') path = "/" + path;
        int at = authority.lastIndexOf('@');
        if (at >= 0) authority = authority.substring(at + 1);
        String host;
        String portStr = null;
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            if (close < 0) return null;
            host = authority.substring(0, close + 1);
            String after = authority.substring(close + 1);
            if (after.startsWith(":")) portStr = after.substring(1);
            else if (!after.isEmpty()) return null;
        } else {
            int colon = authority.lastIndexOf(':');
            host = colon >= 0 ? authority.substring(0, colon) : authority;
            if (colon >= 0) portStr = authority.substring(colon + 1);
        }
        if (host.isEmpty() || host.contains(" ")) return null;
        int port = scheme.equals("https") ? 443 : 80;
        boolean explicit = false;
        if (portStr != null && !portStr.isEmpty()) {
            try {
                port = Integer.parseInt(portStr);
            } catch (NumberFormatException e) {
                return null;
            }
            if (port < 1 || port > 65535) return null;
            explicit = true;
        }
        return new Url(scheme, host.toLowerCase(Locale.ROOT), port, explicit, path);
    }

    /**
     * The IPv4 address a host string denotes under {@code inet_aton} rules (1–4 parts, each decimal, {@code 0x} hex or
     * leading-zero octal), or an IPv4-mapped IPv6 literal ({@code [::ffff:a.b.c.d]} / {@code [::ffff:hhhh:hhhh]});
     * -1 when it is not an IPv4 address.
     */
    static long ipv4(String host) {
        if (host == null || host.isEmpty()) return -1;
        String h = host.toLowerCase(Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]")) return mapped(h.substring(1, h.length() - 1));
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        String[] parts = h.split("\\.", -1);
        if (parts.length < 1 || parts.length > 4) return -1;
        long[] v = new long[parts.length];
        for (int i = 0; i < parts.length; i++) {
            v[i] = part(parts[i]);
            if (v[i] < 0) return -1;
        }
        long result = 0;
        for (int i = 0; i < parts.length - 1; i++) {
            if (v[i] > 255) return -1;
            result |= v[i] << (8 * (3 - i));
        }
        long last = v[parts.length - 1];
        long max = (1L << (8 * (5 - parts.length))) - 1;
        if (last > max) return -1;
        return result | last;
    }

    private static long part(String p) {
        if (p.isEmpty()) return -1;
        try {
            if (p.startsWith("0x")) return p.length() == 2 ? 0 : Long.parseLong(p.substring(2), 16);
            if (p.length() > 1 && p.startsWith("0")) return Long.parseLong(p.substring(1), 8);
            if (!p.chars().allMatch(Character::isDigit)) return -1;
            return p.length() > 10 ? -1 : Long.parseLong(p);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static long mapped(String v6) {
        String prefix = "::ffff:";
        if (!v6.startsWith(prefix)) return -1;
        String tail = v6.substring(prefix.length());
        if (tail.contains(".")) {
            String[] q = tail.split("\\.", -1);
            if (q.length != 4) return -1;
            long r = 0;
            for (String s : q) {
                if (s.isEmpty() || s.length() > 3 || !s.chars().allMatch(Character::isDigit)) return -1;
                long o = Long.parseLong(s);
                if (o > 255) return -1;
                r = (r << 8) | o;
            }
            return r;
        }
        String[] w = tail.split(":", -1);
        if (w.length != 2) return -1;
        try {
            long hi = Long.parseLong(w[0], 16), lo = Long.parseLong(w[1], 16);
            if (w[0].isEmpty() || w[1].isEmpty() || hi > 0xffff || lo > 0xffff || hi < 0 || lo < 0) return -1;
            return (hi << 16) | lo;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    static String dotted(long ip) {
        return ((ip >> 24) & 255) + "." + ((ip >> 16) & 255) + "." + ((ip >> 8) & 255) + "." + (ip & 255);
    }

    /** True for a plain dotted-quad host (the canonical spelling). */
    static boolean isDottedQuad(String host) {
        long ip = ipv4(host);
        return ip >= 0 && dotted(ip).equals(host);
    }

    /** One alternative spelling of an address. */
    record Notation(String label, String host) {}

    /** Equivalent spellings of one IPv4 address, none of which needs DNS. */
    static List<Notation> notations(long ip) {
        List<Notation> out = new ArrayList<>();
        int a = (int) ((ip >> 24) & 255), b = (int) ((ip >> 16) & 255), c = (int) ((ip >> 8) & 255), d = (int) (ip & 255);
        out.add(new Notation("decimal integer", Long.toString(ip)));
        out.add(new Notation("hex integer", "0x" + Long.toHexString(ip)));
        out.add(new Notation("octal dotted", "0" + Integer.toOctalString(a) + ".0" + Integer.toOctalString(b)
                + ".0" + Integer.toOctalString(c) + ".0" + Integer.toOctalString(d)));
        out.add(new Notation("hex dotted", "0x" + Integer.toHexString(a) + ".0x" + Integer.toHexString(b)
                + ".0x" + Integer.toHexString(c) + ".0x" + Integer.toHexString(d)));
        out.add(new Notation("short form", a + "." + ((b << 16) | (c << 8) | d)));
        out.add(new Notation("IPv4-mapped IPv6", "[::ffff:" + Integer.toHexString((a << 8) | b) + ":" + Integer.toHexString((c << 8) | d) + "]"));
        return out;
    }

    /** Hosts the server should not be able to reach: private, loopback, link-local and intranet-style names. */
    static boolean isInternal(String host, Set<String> internalNames) {
        if (host == null) return false;
        String h = host.toLowerCase(Locale.ROOT);
        if (internalNames != null && internalNames.contains(h)) return true;
        long ip = ipv4(h);
        if (ip >= 0) return privateV4(ip);
        if (h.startsWith("[")) {
            String v6 = h.substring(1, h.length() - 1);
            return v6.equals("::1") || v6.equals("::") || v6.startsWith("fc") || v6.startsWith("fd") || v6.startsWith("fe80:");
        }
        if (h.equals("localhost") || !h.contains(".")) return true;
        for (String suffix : new String[]{".localhost", ".internal", ".local", ".lan", ".corp", ".intranet", ".home.arpa"})
            if (h.endsWith(suffix)) return true;
        return false;
    }

    static boolean privateV4(long ip) {
        int a = (int) ((ip >> 24) & 255), b = (int) ((ip >> 16) & 255);
        return a == 127 || a == 10 || a == 0 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)
                || (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127);
    }

    /** Is this the instance-metadata address (or a well-known metadata name)? */
    static boolean isMetadata(String host) {
        long ip = ipv4(host);
        if (ip >= 0) return dotted(ip).equals("169.254.169.254") || dotted(ip).equals("100.100.100.200");
        return host != null && (host.equals("metadata.google.internal") || host.equals("instance-data"));
    }

    /** The target URLs: valid http(s) lines of the target list plus each internal host name as {@code http://name/}. */
    static List<String> targetList(String targets, String hostnames) {
        Set<String> out = new LinkedHashSet<>();
        for (String l : lines(targets)) {
            Url u = parse(l);
            if (u != null) out.add(l.trim());
        }
        for (String n : lines(hostnames)) {
            String url = n.contains("://") ? n : "http://" + n + (n.contains("/") ? "" : "/");
            if (parse(url) != null) out.add(url);
        }
        return new ArrayList<>(out);
    }

    /** Host names (lower case) the user declared internal; URLs in that list contribute their host. */
    static Set<String> internalNames(String hostnames) {
        Set<String> out = new LinkedHashSet<>();
        for (String n : lines(hostnames)) {
            Url u = parse(n.contains("://") ? n : "http://" + n);
            if (u != null) out.add(u.host());
        }
        return out;
    }

    /** Expands a user redirector template; {@code {target}} becomes the URL-encoded target. Null when unusable. */
    static String redirect(String template, String targetUrl) {
        if (template == null || template.isBlank() || redirectProblem(template) != null) return null;
        String t = template.trim();
        return t.replace("{target}", URLEncoder.encode(targetUrl, StandardCharsets.UTF_8));
    }

    /**
     * Why a non-empty redirector template cannot be used (the redirector phase would be skipped), or null when it is
     * empty (the phase is simply off) or usable. Shared by the settings validation and {@link #redirect}.
     */
    static String redirectProblem(String template) {
        if (template == null || template.isBlank()) return null;
        String t = template.trim();
        if (!t.contains("{target}")) return "the template has no {target} placeholder";
        if (t.contains(" ")) return "the template contains a space";
        if (parse(t.replace("{target}", "x")) == null) return "the template is not an absolute http:// or https:// URL";
        return null;
    }

    /** Non-comment lines of the target list that are not http(s) URLs (they are ignored by {@link #targetList}). */
    static List<String> invalidTargets(String targets) {
        List<String> out = new ArrayList<>();
        for (String l : lines(targets)) if (parse(l) == null) out.add(l);
        return out;
    }

    /** Non-comment lines of the host-name list that do not make a valid {@code http://name/} URL. */
    static List<String> invalidHostnames(String hostnames) {
        List<String> out = new ArrayList<>();
        for (String n : lines(hostnames)) {
            String url = n.contains("://") ? n : "http://" + n + (n.contains("/") ? "" : "/");
            if (parse(url) == null) out.add(n);
        }
        return out;
    }

    static List<String> lines(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        for (String l : s.split("\\r?\\n")) {
            String t = l.trim();
            if (!t.isEmpty() && !t.startsWith("#")) out.add(t);
        }
        return out;
    }

    // ---------------------------------------------------------------- fetch-parameter candidates

    /** Menu / table label of a parameter: the bare name for the query string, otherwise where it lives. */
    static String paramLabel(String name, String type) {
        return switch (type) {
            case "BODY" -> name + ", form body";
            case "JSON" -> name + ", JSON body";
            default -> name;
        };
    }

    static final Pattern NAME = Pattern.compile("(?i)^(.*[_-])?(url|uri|link|href|src|dest|destination|redirect|return|next|"
            + "callback|webhook|hook|endpoint|target|proxy|fetch|load|image|img|avatar|icon|logo|feed|rss|host|domain|site|"
            + "website|server|document|pdf|preview|import|download|remote|source|resource|api)([_-].*)?$");
    static final Pattern URLISH = Pattern.compile("(?i)^(https?)(:|%3a)(//|%2f%2f)|^//|^(%2f){2}|^www\\.");

    /** Does this parameter look like it carries a URL the server fetches? */
    static boolean candidate(String name, String rawValue) {
        String v;
        try {
            v = URLDecoder.decode(rawValue == null ? "" : rawValue, StandardCharsets.UTF_8).trim();
        } catch (IllegalArgumentException e) {
            v = rawValue == null ? "" : rawValue;
        }
        v = v.replace("\\/", "/");   // JSON-escaped slashes
        return URLISH.matcher(v).find() || NAME.matcher(name == null ? "" : name).matches();
    }
}
