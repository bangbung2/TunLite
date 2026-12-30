package id.tun.lite;

import android.app.*;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.*;
import android.util.Base64;
import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.util.Arrays;
import javax.net.ssl.*;
import org.json.JSONObject;

/** VPN MASQUE: CONNECT-IP di atas HTTP/2 (dialek Cloudflare). */
public class TunnelService extends VpnService {
    static volatile String state = "Terputus";
    static volatile boolean active;

    private volatile ParcelFileDescriptor tun;
    private volatile Socket raw;
    private volatile OutputStream net;
    private long connWindow, streamWindow, peerInitial;
    private final Object lock = new Object();

    @Override public int onStartCommand(Intent i, int flags, int id) {
        if (i == null || "stop".equals(i.getAction())) { shutdown("Terputus"); return START_NOT_STICKY; }
        if (active) return START_NOT_STICKY;
        try {
            foreground();
            JSONObject a = new JSONObject(i.getStringExtra("account"));
            String sni = i.getStringExtra("sni");
            ParcelFileDescriptor fd = new Builder().setSession("TunLite").setMtu(1280)
                .addAddress(a.getString("ipv4"), 32).addAddress(a.getString("ipv6"), 128)
                .addRoute("0.0.0.0", 0).addRoute("::", 0)
                .addDnsServer("1.1.1.1").addDnsServer("1.0.0.1")
                .setBlocking(true).establish();
            if (fd == null) throw new IOException("Izin VPN belum diberikan");
            tun = fd;
            active = true;
            new Thread(() -> upload(fd)).start();
            new Thread(() -> session(fd, a, sni)).start();
        } catch (Exception e) { shutdown("Gagal: " + e.getMessage()); }
        return START_NOT_STICKY;
    }

    private void foreground() {
        NotificationManager m = getSystemService(NotificationManager.class);
        m.createNotificationChannel(new NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW));
        Notification n = new Notification.Builder(this, "vpn").setContentTitle("TunLite VPN")
            .setSmallIcon(R.drawable.ic_fg).build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
        else startForeground(1, n);
    }

    private void shutdown(String why) {
        state = why;
        active = false;
        ParcelFileDescriptor fd = tun;
        tun = null;
        closeQuietly(fd);
        closeQuietly(raw);
        stopForeground(true);
        stopSelf();
    }

    @Override public void onRevoke() { shutdown("VPN dicabut sistem"); }
    @Override public void onDestroy() { if (active) shutdown("Terputus"); super.onDestroy(); }

    private static void closeQuietly(Closeable c) {
        try { if (c != null) c.close(); } catch (IOException ignored) {}
    }

    /** Koneksi dan sambung ulang otomatis. */
    private void session(ParcelFileDescriptor fd, JSONObject a, String sni) {
        while (tun == fd) {
            try {
                state = "Menghubungkan…";
                connect(a, sni, fd);
            } catch (Exception e) {
                if (tun == fd) state = "Putus: " + e.getMessage() + " (ulang 3 dtk)";
            }
            net = null;
            closeQuietly(raw);
            SystemClock.sleep(3000);
        }
    }

    private void connect(JSONObject a, String sni, ParcelFileDescriptor fd) throws Exception {
        Socket s = new Socket();
        raw = s;
        s.bind(new InetSocketAddress(0));
        if (!protect(s)) throw new IOException("protect(socket) gagal");
        s.connect(new InetSocketAddress(a.getString("endpoint_v4"), 443), 10000);
        s.setSoTimeout(60000);
        SSLSocket tls = (SSLSocket) context(a).getSocketFactory().createSocket(s, sni, 443, true);
        SSLParameters p = tls.getSSLParameters();
        p.setApplicationProtocols(new String[]{"h2"});
        p.setServerNames(java.util.Collections.singletonList(new SNIHostName(sni)));
        tls.setSSLParameters(p);
        tls.startHandshake();

        DataInputStream in = new DataInputStream(new BufferedInputStream(tls.getInputStream(), 32768));
        OutputStream out = new BufferedOutputStream(tls.getOutputStream(), 32768);
        synchronized (lock) { connWindow = streamWindow = peerInitial = 65535; }
        out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes("US-ASCII"));
        frame(out, 4, 0, 0, new byte[]{0, 4, 1, 0, 0, 0});          // window stream 16 MB
        frame(out, 8, 0, 0, int32(16 << 20));                        // window koneksi
        ByteArrayOutputStream h = new ByteArrayOutputStream();
        header(h, 2, null, "CONNECT");
        header(h, 1, null, "cloudflareaccess.com:443");
        header(h, 0, "cf-connect-proto", "cf-connect-ip");
        header(h, 0, "pq-enabled", "false");
        frame(out, 1, 4, 1, h.toByteArray());
        out.flush();

        new Thread(() -> {   // keepalive
            while (tun == fd && !tls.isClosed()) {
                SystemClock.sleep(25000);
                try { synchronized (lock) { frame(out, 6, 0, 0, new byte[8]); out.flush(); } }
                catch (IOException e) { break; }
            }
        }).start();

        Capsules c = new Capsules(in, out);
        try (FileOutputStream down = new FileOutputStream(fd.getFileDescriptor()) {
                 @Override public void close() {} }) {
            while (tun == fd) {
                long type = c.varint(), len = c.varint();
                if (len > 65535) throw new IOException("Capsule terlalu besar");
                byte[] data = new byte[(int) len];
                for (int i = 0; i < data.length; i++) data[i] = (byte) c.next();
                if (type == 0 && len >= 20) down.write(data);
            }
        }
    }

    /** Membaca frame h2 dan menyajikan isi DATA sebagai aliran byte. */
    private final class Capsules {
        private final DataInputStream in;
        private final OutputStream out;
        private byte[] buf = new byte[0];
        private int pos;

        Capsules(DataInputStream in, OutputStream out) { this.in = in; this.out = out; }

        int next() throws IOException {
            while (pos >= buf.length) readFrame();
            return buf[pos++] & 255;
        }

        long varint() throws IOException {
            int first = next();
            long v = first & 63;
            for (int i = 1; i < 1 << (first >> 6); i++) v = v << 8 | next();
            return v;
        }

        private void readFrame() throws IOException {
            int len = in.readUnsignedByte() << 16 | in.readUnsignedShort();
            int type = in.readUnsignedByte(), flags = in.readUnsignedByte();
            int stream = in.readInt() & 0x7fffffff;
            if (len > 16384) throw new IOException("Frame terlalu besar");
            byte[] d = new byte[len];
            in.readFully(d);
            if (type == 0 && stream == 1) {
                int start = (flags & 8) != 0 ? 1 : 0;
                buf = start == 0 ? d : Arrays.copyOfRange(d, 1, len - (d[0] & 255));
                pos = 0;
                if (len > 0) synchronized (lock) {
                    frame(out, 8, 0, 0, int32(len));
                    frame(out, 8, 0, 1, int32(len));
                    out.flush();
                }
                if ((flags & 1) != 0) throw new IOException("Stream ditutup server");
            } else if (type == 1 && stream == 1) {
                int i = (flags & 8) != 0 ? 1 : 0;
                if ((flags & 32) != 0) i += 5;
                while (i < len && (d[i] & 0xe0) == 0x20) i++;   // lewati update tabel HPACK
                if (i >= len || (d[i] & 255) != 0x88) throw new IOException("Ditolak server (bukan status 200)");
                net = out;
                state = "Terhubung";
            } else if (type == 4 && (flags & 1) == 0) {
                synchronized (lock) {
                    for (int i = 0; i + 6 <= len; i += 6) {
                        if (d[i + 1] == 4) {
                            long v = uint(d, i + 2);
                            streamWindow += v - peerInitial;
                            peerInitial = v;
                        }
                    }
                    frame(out, 4, 1, 0, new byte[0]);
                    out.flush();
                }
            } else if (type == 6 && (flags & 1) == 0) {
                synchronized (lock) { frame(out, 6, 1, 0, d); out.flush(); }
            } else if (type == 8) {
                synchronized (lock) {
                    if (stream == 0) connWindow += uint(d, 0);
                    else if (stream == 1) streamWindow += uint(d, 0);
                }
            } else if (type == 7 || (type == 3 && stream == 1)) {
                throw new IOException("Server memutus koneksi");
            }
        }
    }

    /** Paket dari HP menjadi capsule DATAGRAM. */
    private void upload(ParcelFileDescriptor fd) {
        byte[] pkt = new byte[32767];
        try {
            FileInputStream in = new FileInputStream(fd.getFileDescriptor());
            while (tun == fd) {
                int n = in.read(pkt);
                OutputStream out = net;
                if (n <= 0 || n > 16000 || out == null) continue;
                ByteArrayOutputStream c = new ByteArrayOutputStream(n + 3);
                c.write(0);
                if (n < 64) c.write(n);
                else { c.write(0x40 | n >> 8); c.write(n); }
                c.write(pkt, 0, n);
                try {
                    synchronized (lock) {
                        if (c.size() > connWindow || c.size() > streamWindow) continue;  // penuh: drop
                        connWindow -= c.size();
                        streamWindow -= c.size();
                        frame(out, 0, 0, 1, c.toByteArray());
                        out.flush();
                    }
                } catch (IOException e) { net = null; closeQuietly(raw); }
            }
        } catch (IOException e) {
            if (tun == fd) state = "TUN berhenti: " + e.getMessage();
        }
    }

    private static void frame(OutputStream o, int type, int flags, int stream, byte[] d) throws IOException {
        o.write(new byte[]{(byte) (d.length >> 16), (byte) (d.length >> 8), (byte) d.length, (byte) type, (byte) flags});
        o.write(int32(stream));
        o.write(d);
    }

    private static byte[] int32(int v) {
        return new byte[]{(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    private static long uint(byte[] d, int i) {
        return ((d[i] & 127L) << 24) | ((d[i + 1] & 255) << 16) | ((d[i + 2] & 255) << 8) | (d[i + 3] & 255);
    }

    private static void header(ByteArrayOutputStream o, int index, String name, String value) throws IOException {
        o.write(index);
        if (index == 0) { o.write(name.length()); o.write(name.getBytes("US-ASCII")); }
        o.write(value.length());
        o.write(value.getBytes("US-ASCII"));
    }

    /* ---------- TLS: sertifikat klien + pin kunci server ---------- */

    private static SSLContext context(JSONObject a) throws Exception {
        byte[] sec1 = Base64.decode(a.getString("private_key"), Base64.DEFAULT);
        AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
        ap.init(new ECGenParameterSpec("secp256r1"));
        PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(
            new BigInteger(1, Arrays.copyOfRange(sec1, 7, 39)), ap.getParameterSpec(ECParameterSpec.class)));

        byte[] spki = cat(hex("3059301306072a8648ce3d020106082a8648ce3d03010703420004"),
            Arrays.copyOfRange(sec1, sec1.length - 64, sec1.length));
        byte[] alg = hex("300a06082a8648ce3d040302");
        byte[] tbs = der(0x30, cat(hex("a003020102020101"), alg, hex("3000"),
            der(0x30, cat(der(0x17, "250101000000Z".getBytes("US-ASCII")), der(0x17, "490101000000Z".getBytes("US-ASCII")))),
            hex("3000"), spki));
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(key);
        sig.update(tbs);
        byte[] cert = der(0x30, cat(tbs, alg, der(0x03, cat(new byte[1], sig.sign()))));
        X509Certificate x = (X509Certificate) CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(cert));

        byte[] pin = Base64.decode(a.getString("endpoint_pub_key").replaceAll("-----[^-]+-----|\\s", ""), Base64.DEFAULT);
        KeyManager km = new X509ExtendedKeyManager() {
            public String chooseClientAlias(String[] t, Principal[] i, Socket s) { return "c"; }
            public String[] getClientAliases(String t, Principal[] i) { return new String[]{"c"}; }
            public X509Certificate[] getCertificateChain(String n) { return new X509Certificate[]{x}; }
            public PrivateKey getPrivateKey(String n) { return key; }
            public String chooseServerAlias(String t, Principal[] i, Socket s) { return null; }
            public String[] getServerAliases(String t, Principal[] i) { return null; }
        };
        TrustManager tm = new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String t) throws CertificateException {
                throw new CertificateException();
            }
            public void checkServerTrusted(X509Certificate[] c, String t) throws CertificateException {
                if (c.length == 0 || !Arrays.equals(c[0].getPublicKey().getEncoded(), pin))
                    throw new CertificateException("Kunci server tidak cocok");
            }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(new KeyManager[]{km}, new TrustManager[]{tm}, null);
        return ctx;
    }

    private static byte[] cat(byte[]... parts) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts) o.write(p);
        return o.toByteArray();
    }

    private static byte[] der(int tag, byte[] v) throws IOException {
        byte[] len = v.length < 128 ? new byte[]{(byte) v.length}
            : v.length < 256 ? new byte[]{(byte) 0x81, (byte) v.length}
            : new byte[]{(byte) 0x82, (byte) (v.length >> 8), (byte) v.length};
        return cat(new byte[]{(byte) tag}, len, v);
    }

    private static byte[] hex(String s) {
        byte[] r = new byte[s.length() / 2];
        for (int i = 0; i < r.length; i++) r[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return r;
    }
}
