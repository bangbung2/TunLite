package id.tun.lite;

import android.app.Activity;
import android.content.ClipboardManager;
import android.content.*;
import android.os.Bundle;
import android.text.*;
import android.view.View;
import android.widget.*;
import org.json.JSONObject;

public class MainActivity extends Activity {
    private SharedPreferences prefs;
    private JSONObject acc;
    private LinearLayout box;
    private EditText license, jwt, sni, out;
    private Spinner format;
    private TextView status;
    private Button warpBtn, ztBtn, vpnBtn;
    private final android.os.Handler ui = new android.os.Handler();
    private String lastState = TunnelService.state;
    private final Runnable poll = new Runnable() {
        public void run() {
            vpnBtn.setText(TunnelService.active ? "Putuskan VPN" : "Hubungkan VPN");
            if (!TunnelService.state.equals(lastState)) status.setText(lastState = TunnelService.state);
            ui.postDelayed(this, 500);
        }
    };

    @Override protected void onResume() { super.onResume(); ui.post(poll); }
    @Override protected void onPause() { ui.removeCallbacks(poll); super.onPause(); }

    private void toggle() {
        if (TunnelService.active) { startService(new Intent(this, TunnelService.class).setAction("stop")); return; }
        if (acc.length() == 0) { status.setText("Buat akun dulu"); return; }
        if (sni.getText().toString().trim().isEmpty()) { status.setText("Isi SNI dulu"); return; }
        Intent ask = android.net.VpnService.prepare(this);
        if (ask != null) startActivityForResult(ask, 1);
        else connect();
    }

    @Override protected void onActivityResult(int req, int result, Intent data) {
        if (req == 1 && result == RESULT_OK) connect();
    }

    private void connect() {
        JSONObject a = acc.optJSONObject(acc.has("warp") ? "warp" : "zero_trust");
        startForegroundService(new Intent(this, TunnelService.class)
            .putExtra("account", a.toString())
            .putExtra("sni", sni.getText().toString().trim().split("\\s+")[0]));
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        prefs = getSharedPreferences("acc", MODE_PRIVATE);
        try { acc = new JSONObject(prefs.getString("json", "{}")); }
        catch (Exception e) { acc = new JSONObject(); }

        box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int p = (int) (16 * getResources().getDisplayMetrics().density);
        box.setPadding(p, p, p, p);
        ScrollView scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        scroll.addView(box);
        setContentView(scroll);

        status = add(new TextView(this));
        vpnBtn = button("Hubungkan VPN", v -> toggle());
        license = input("License WARP+ (opsional)", 1);
        warpBtn = button("Buat akun WARP", v -> create(false));
        jwt = input("Token JWT Zero Trust", 2);
        ztBtn = button("Buat akun Zero Trust", v -> create(true));
        TextView label = add(new TextView(this));
        label.setText("Daftar SNI (satu per baris; Xray pakai baris pertama)");
        sni = input("SNI", 3);
        sni.setText(prefs.getString("sni", "v.whatsapp.net\na-trust.at\nkuncung.uber.com"));
        format = add(new Spinner(this));
        format.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item,
            new String[]{"Xray JSON", "Backup usque", "Clash / Mihomo YAML"}));
        out = input("Hasil config", 12);
        out.setKeyListener(null);
        out.setTextIsSelectable(true);
        out.setTextSize(12);
        button("Salin", v -> {
            ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE))
                .setPrimaryClip(ClipData.newPlainText("config", out.getText()));
            status.setText("Config disalin");
        });
        button("Bagikan", v -> startActivity(Intent.createChooser(
            new Intent(Intent.ACTION_SEND).setType("text/plain")
                .putExtra(Intent.EXTRA_TEXT, out.getText().toString()), "Bagikan config")));

        sni.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            public void onTextChanged(CharSequence s, int a, int b, int c) {}
            public void afterTextChanged(Editable s) {
                prefs.edit().putString("sni", s.toString()).apply();
                render();
            }
        });
        format.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            public void onItemSelected(AdapterView<?> a, View v, int i, long id) { render(); }
            public void onNothingSelected(AdapterView<?> a) {}
        });
        status.setText(acc.length() == 0 ? "Belum ada akun" : "Akun tersimpan: " + acc.length());
        render();
    }

    private <T extends View> T add(T v) { box.addView(v, -1, -2); return v; }

    private EditText input(String hint, int lines) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            | (lines > 1 ? InputType.TYPE_TEXT_FLAG_MULTI_LINE : 0));
        if (lines > 1) { e.setMinLines(lines); e.setMaxLines(lines); }
        return add(e);
    }

    private Button button(String text, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(text);
        b.setOnClickListener(l);
        return add(b);
    }

    private void create(boolean zt) {
        String t = jwt.getText().toString().trim(), lic = license.getText().toString().trim();
        warpBtn.setEnabled(false);
        ztBtn.setEnabled(false);
        status.setText("Mendaftar…");
        new Thread(() -> {
            try {
                JSONObject a = Warp.create(zt, t, lic);
                String warn = Warp.warning;
                runOnUiThread(() -> {
                    try {
                        acc.put(zt ? "zero_trust" : "warp", a);
                        prefs.edit().putString("json", acc.toString()).apply();
                        render();
                        done(warn.isEmpty() ? "Akun berhasil dibuat" : warn);
                    } catch (Exception e) { done("Gagal: " + e.getMessage()); }
                });
            } catch (Exception e) {
                runOnUiThread(() -> done("Gagal: " + e.getMessage()));
            }
        }).start();
    }

    private void done(String text) {
        status.setText(text);
        warpBtn.setEnabled(true);
        ztBtn.setEnabled(true);
    }

    private void render() {
        try { out.setText(Export.make(format.getSelectedItemPosition(), acc, sni.getText().toString())); }
        catch (Exception e) { out.setText("Gagal membuat config: " + e.getMessage()); }
    }
}
