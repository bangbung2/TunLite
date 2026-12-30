package id.tun.lite;

import org.json.*;
import java.util.*;

/** Ubah akun tersimpan menjadi Xray JSON, backup usque, atau Clash YAML. */
final class Export {
    static final String[] KEYS = {"warp", "zero_trust"}, NAMES = {"WARP", "ZeroTrust"};

    private static String q(String s) { return JSONObject.quote(s).replace("\\/", "/"); }
    private static JSONArray arr(Object... v) { JSONArray a = new JSONArray(); for (Object o : v) a.put(o); return a; }
    private static JSONObject obj(Object... kv) throws JSONException {
        JSONObject o = new JSONObject();
        for (int i = 0; i < kv.length; i += 2) o.put((String) kv[i], kv[i + 1]);
        return o;
    }

    static String make(int format, JSONObject acc, String sniText) throws JSONException {
        List<String> snis = new ArrayList<>(), keys = new ArrayList<>(), names = new ArrayList<>();
        for (String s : sniText.trim().split("\\s+")) if (!s.isEmpty() && !snis.contains(s)) snis.add(s);
        for (int i = 0; i < KEYS.length; i++) if (acc.has(KEYS[i])) { keys.add(KEYS[i]); names.add(NAMES[i]); }
        if (keys.isEmpty() || snis.isEmpty()) return "";
        if (format == 1) {
            JSONObject o = obj("version", "1.0", "type", "usque_accounts_backup", "exported_at", System.currentTimeMillis());
            for (String k : keys) o.put(k, acc.getJSONObject(k));
            return o.toString(2).replace("\\/", "/");
        }
        return format == 0 ? xray(acc, keys, names, snis.get(0)) : clash(acc, keys, names, snis);
    }

    private static String xray(JSONObject acc, List<String> keys, List<String> names, String sni) throws JSONException {
        JSONArray out = new JSONArray();
        for (int i = 0; i < keys.size(); i++) {
            JSONObject a = acc.getJSONObject(keys.get(i));
            out.put(obj("tag", names.get(i).toLowerCase(Locale.US) + "-masque", "protocol", "masque",
                "settings", obj("address", a.getString("endpoint_v4"), "port", 443, "remoteDNS", arr("1.1.1.1", "1.0.0.1")),
                "streamSettings", obj("network", "masque", "security", "tls",
                    "masqueSettings", obj("warp", obj("privateKey", a.getString("private_key"),
                        "publicKey", a.getString("endpoint_pub_key"),
                        "address", arr(a.getString("ipv4") + "/32", a.getString("ipv6") + "/128"))),
                    "tlsSettings", obj("serverName", sni, "alpn", arr("h2"), "fingerprint", "chrome"))));
        }
        String first = out.getJSONObject(0).getString("tag");
        out.put(obj("tag", "direct", "protocol", "freedom", "settings", new JSONObject()));
        out.put(obj("tag", "block", "protocol", "blackhole", "settings", new JSONObject()));
        return obj("log", obj("loglevel", "warning"),
            "inbounds", arr(
                obj("tag", "socks-in", "listen", "127.0.0.1", "port", 10808, "protocol", "socks",
                    "settings", obj("auth", "noauth", "udp", true)),
                obj("tag", "http-in", "listen", "127.0.0.1", "port", 10809, "protocol", "http", "settings", new JSONObject())),
            "outbounds", out,
            "routing", obj("domainStrategy", "IPIfNonMatch", "rules", arr(
                obj("type", "field", "inboundTag", arr("socks-in", "http-in"), "outboundTag", first))))
            .toString(2).replace("\\/", "/");
    }

    private static String clash(JSONObject acc, List<String> keys, List<String> names, List<String> snis) throws JSONException {
        StringBuilder y = new StringBuilder("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: true\n\nproxies:\n");
        List<String> all = new ArrayList<>(), groups = new ArrayList<>();
        for (int i = 0; i < keys.size(); i++) for (String s : snis) {
            JSONObject a = acc.getJSONObject(keys.get(i));
            String name = names.get(i) + "-h2-" + s;
            all.add(name);
            String pub = a.getString("endpoint_pub_key").replaceAll("-----[^-]+-----|\\s", "");
            y.append("  - name: ").append(q(name))
             .append("\n    type: masque\n    server: ").append(a.getString("endpoint_v4"))
             .append("\n    port: 443\n    private-key: ").append(q(a.getString("private_key")))
             .append("\n    public-key: ").append(q(pub))
             .append("\n    mtu: 1280\n    udp: true\n    network: h2\n    sni: ").append(q(s))
             .append("\n    ip: ").append(a.getString("ipv4")).append("/32")
             .append("\n    ipv6: ").append(q(a.getString("ipv6") + "/128")).append('\n');
        }
        y.append("\nproxy-groups:\n");
        for (String s : snis) {
            List<String> list = new ArrayList<>();
            for (String n : names) list.add(n + "-h2-" + s);
            groups.add("SNI-" + s);
            group(y, "SNI-" + s, list);
        }
        groups.addAll(all);
        group(y, "PROXY", groups);
        return y.append("\nrules:\n  - MATCH,PROXY\n").toString();
    }

    private static void group(StringBuilder y, String name, List<String> list) {
        y.append("  - name: ").append(q(name)).append("\n    type: select\n    proxies:\n");
        for (String p : list) y.append("      - ").append(q(p)).append('\n');
    }
}
