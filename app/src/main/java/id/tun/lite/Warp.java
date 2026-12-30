package id.tun.lite;

import android.util.Base64;
import org.json.*;
import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.ECGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.*;

/** Pendaftaran akun MASQUE langsung dari HP (tanpa Worker). */
final class Warp {
    private static final String API = "https://api.cloudflareclient.com/v0a4471/reg";
    static String warning = "";

    static JSONObject create(boolean zt, String jwt, String license) throws Exception {
        warning = "";
        if (zt && jwt.isEmpty()) throw new Exception("Zero Trust butuh token JWT");
        byte[] rnd = new byte[32];
        new SecureRandom().nextBytes(rnd);
        SimpleDateFormat iso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        iso.setTimeZone(TimeZone.getTimeZone("UTC"));
        JSONObject body = new JSONObject().put("key", b64(rnd)).put("install_id", "")
            .put("fcm_token", "").put("tos", iso.format(new Date())).put("model", "PC")
            .put("serial_number", UUID.randomUUID().toString().substring(0, 18))
            .put("os_version", "").put("key_type", "curve25519")
            .put("tunnel_type", "wireguard").put("locale", "en-US");
        JSONObject reg = call("POST", API, body, null, zt ? jwt : null);
        String id = reg.getString("id"), token = reg.getString("token");

        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair k = g.generateKeyPair();
        JSONObject dev = call("PATCH", API + "/" + id, new JSONObject()
            .put("key", b64(k.getPublic().getEncoded()))
            .put("key_type", "secp256r1").put("tunnel_type", "masque"), token, null);
        if (!zt && !license.isEmpty()) {
            try { call("PUT", API + "/" + id + "/account", new JSONObject().put("license", license), token, null); }
            catch (Exception e) { warning = "Akun jadi, tapi license gagal: " + e.getMessage(); }
        }
        JSONObject c = dev.getJSONObject("config");
        JSONObject ip = c.getJSONObject("interface").getJSONObject("addresses");
        return new JSONObject().put("private_key", b64(sec1(k)))
            .put("endpoint_v4", zt ? "162.159.197.2" : "162.159.198.2")
            .put("endpoint_v6", zt ? "2606:4700:102::2" : "2606:4700:103::2")
            .put("endpoint_h2_v4", "").put("endpoint_h2_v6", "")
            .put("endpoint_pub_key", c.getJSONArray("peers").getJSONObject(0).getString("public_key"))
            .put("id", id).put("access_token", token)
            .put("ipv4", ip.getString("v4")).put("ipv6", ip.getString("v6"));
    }

    private static JSONObject call(String method, String url, JSONObject body, String token, String jwt) throws Exception {
        HttpURLConnection h = (HttpURLConnection) new URL(url).openConnection();
        try {
            h.setRequestMethod(method);
            h.setConnectTimeout(15000);
            h.setReadTimeout(20000);
            h.setRequestProperty("User-Agent", "WARP for Android");
            h.setRequestProperty("CF-Client-Version", "a-6.35-4471");
            h.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
            if (token != null) h.setRequestProperty("Authorization", "Bearer " + token);
            if (jwt != null) h.setRequestProperty("CF-Access-Jwt-Assertion", jwt);
            h.setDoOutput(true);
            try (OutputStream o = h.getOutputStream()) { o.write(body.toString().getBytes("UTF-8")); }
            int code = h.getResponseCode();
            InputStream in = code < 300 ? h.getInputStream() : h.getErrorStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            if (in != null) {
                byte[] b = new byte[4096];
                for (int n; (n = in.read(b)) > 0; ) out.write(b, 0, n);
                in.close();
            }
            String text = out.toString("UTF-8");
            if (code >= 300) throw new Exception("HTTP " + code + ": " + text.substring(0, Math.min(300, text.length())));
            return new JSONObject(text);
        } finally { h.disconnect(); }
    }

    private static String b64(byte[] b) { return Base64.encodeToString(b, Base64.NO_WRAP); }

    private static byte[] fixed(BigInteger v) {
        byte[] a = v.toByteArray(), r = new byte[32];
        int n = Math.min(a.length, 32);
        System.arraycopy(a, a.length - n, r, 32 - n, n);
        return r;
    }

    /** Format SEC1 (MHcCAQEE...), sama seperti usque. */
    private static byte[] sec1(KeyPair k) throws IOException {
        ECPublicKey pub = (ECPublicKey) k.getPublic();
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(new byte[]{0x30, 0x77, 2, 1, 1, 4, 32});
        o.write(fixed(((ECPrivateKey) k.getPrivate()).getS()));
        o.write(new byte[]{(byte) 0xa0, 10, 6, 8, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 3, 1, 7,
                (byte) 0xa1, 0x44, 3, 0x42, 0, 4});
        o.write(fixed(pub.getW().getAffineX()));
        o.write(fixed(pub.getW().getAffineY()));
        return o.toByteArray();
    }
}
