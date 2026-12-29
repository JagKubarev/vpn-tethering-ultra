package io.github.jagkubarev.vpntether;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Bundle;
import android.util.Base64;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Вход в аккаунт Mozilla для Firefox VPN: настоящая страница
 * accounts.firefox.com. Пароль вводится на ней, приложение его не читает. После входа страница
 * сама отдаёт сессию событием WebChannelMessageToChrome (github.com/mozilla/fxa,
 * fxa-settings/src/lib/channels/firefox.ts). Режим service=vpn без keys_jwk: ключей синхронизации
 * (пароли, закладки) в нём нет. root-моста в этом окне нет, User-Agent обычный.
 */
public class LoginActivity extends Activity {
    private static final String HOST = "accounts.firefox.com";
    private static final String CLIENT = "5882386c6d801776";   // как clientID в tools/vtfox/session.go
    private static final String SCOPE = "profile https://identity.mozilla.com/apps/vpn";

    /** Готовая сессия для страницы WebUI: забирается один раз (KsuBridge.fxLoginTake), в Intent и на диск не пишется. */
    private static final AtomicReference<String> RESULT = new AtomicReference<>();
    static String take() { return RESULT.getAndSet(null); }

    // мост виден и вложенным фреймам — без этой метки сообщения не принимаются
    private final String nonce = random(24);
    private WebView web;
    private ProgressBar bar;
    private LinearLayout failBox;
    private TextView failText;
    private boolean failed, leaving, clean, fresh;   // clean — остатки прошлого входа стёрты, fresh — история ещё с той страницей
    private int code;              // отказ сервера на саму страницу, 0 — не было
    private String session;        // последняя сессия от страницы; до ввода кода из письма она не подтверждена
    private String token = "";      // её ключ: после перезагрузки страницы проверка продолжается

    @Override
    @SuppressLint({"SetJavaScriptEnabled", "JavascriptInterface"})
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        int pad = (int) (12 * getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        LinearLayout head = new LinearLayout(this);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setPadding(pad, pad / 2, pad / 2, pad / 2);
        TextView title = new TextView(this);
        title.setText(getString(R.string.login_title, HOST));
        title.setTextSize(15);
        head.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        Button close = new Button(this, null, android.R.attr.borderlessButtonStyle);
        close.setText(R.string.close);
        close.setOnClickListener(v -> leave());
        head.addView(close);
        root.addView(head);

        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        root.addView(bar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, pad / 2));

        failBox = new LinearLayout(this);
        failBox.setOrientation(LinearLayout.VERTICAL);
        failBox.setGravity(Gravity.CENTER);
        failBox.setPadding(pad * 2, pad * 2, pad * 2, pad * 2);
        failBox.setVisibility(View.GONE);
        failText = new TextView(this);
        failText.setTextSize(16);
        failText.setGravity(Gravity.CENTER);
        failBox.addView(failText);
        Button retry = new Button(this);
        retry.setText(R.string.retry);
        retry.setOnClickListener(v -> load());
        failBox.addView(retry, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(failBox, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        web = new WebView(this);
        root.addView(web, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        setContentView(root);

        WebView.setWebContentsDebuggingEnabled((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setDomStorageEnabled(true);
        web.getSettings().setAllowFileAccess(false);
        web.getSettings().setAllowContentAccess(false);
        web.addJavascriptInterface(new Channel(), "vtlogin");
        web.setWebChromeClient(new WebChromeClient() {
            @Override public void onProgressChanged(WebView v, int p) {
                bar.setProgress(p);
                bar.setVisibility(p < 100 ? View.VISIBLE : View.INVISIBLE);
            }
        });
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                if (!req.isForMainFrame() || ours(req.getUrl())) return false;
                // условия, справка — в обычный браузер
                try { startActivity(new Intent(Intent.ACTION_VIEW, req.getUrl())); } catch (ActivityNotFoundException ignored) { }
                return true;
            }
            @Override public void onPageStarted(WebView v, String url, Bitmap icon) {
                // формы (POST) мимо shouldOverrideUrlLoading: «Войти через Google» — Google во встроенные окна не пускает
                if (!ours(Uri.parse(url)) && !url.startsWith("about:")) {
                    v.stopLoading();
                    Toast.makeText(LoginActivity.this, R.string.login_mail_only, Toast.LENGTH_LONG).show();
                    load();
                    return;
                }
                hook();
            }
            @Override public void onPageCommitVisible(WebView v, String url) { hook(); }
            @Override public void onPageFinished(WebView v, String url) {
                if (leaving) return;
                if (!clean) { clean = fresh = true; load(); return; }
                if (fresh && ours(Uri.parse(url))) { fresh = false; v.clearHistory(); }   // «назад» — не на пустую страницу
                hook();
                // отказ с пустым телом (29.12, MT6580): вместо страницы — заглушка WebView, без кода и без «Повторить»
                if (code >= 400 && !failed) v.evaluateJavascript("location.protocol", p -> { if (!leaving && code >= 400 && String.valueOf(p).contains("chrome-error")) fail("HTTP " + code); });
            }
            @Override public void onReceivedError(WebView v, WebResourceRequest req, WebResourceError e) {
                // без скриптов с cdn. — белый экран (YOTA 23.12: адрес закрыт, через WARP открыт)
                boolean cdn = ("cdn." + HOST).equals(req.getUrl().getHost()) && String.valueOf(req.getUrl().getPath()).endsWith(".js");
                if (req.isForMainFrame() || cdn) fail(e.getDescription().toString());
            }
            @Override public void onReceivedHttpError(WebView v, WebResourceRequest req, WebResourceResponse r) {
                if (!req.isForMainFrame()) return;
                code = r.getStatusCode();
                Log.w(MainActivity.TAG, "вход: страница — HTTP " + code);
                // 429 — слишком много запросов с адреса. Прочие 4xx с телом не трогаем: это может быть проверка, которую страница пройдёт сама
                if (code >= 500 || code == 429) fail("HTTP " + code);
            }
        });
        load();
    }

    private static boolean ours(Uri u) { return "https".equals(u.getScheme()) && HOST.equals(u.getHost()); }

    private void load() {
        failed = false;
        code = 0;
        failBox.setVisibility(View.GONE);
        web.setVisibility(View.VISIBLE);
        if (!clean) {
            // Незаконченный вход остаётся в localStorage: leave() стирает, но процесс могут убить раньше записи на диск (27.12, MT6580: через
            // 2 мс). С ним страница вечно крутит «Загрузка…» (4 из 4). Поэтому стираем и до открытия — своей страницей с тем же origin, без сети
            web.loadDataWithBaseURL("https://" + HOST + "/", "<script>localStorage.clear();sessionStorage.clear()</script>", "text/html", "utf-8", null);
            return;
        }
        web.loadUrl(new Uri.Builder().scheme("https").authority(HOST).path("/")
                .appendQueryParameter("context", "oauth_webchannel_v1")
                .appendQueryParameter("client_id", CLIENT)
                .appendQueryParameter("service", "vpn")
                .appendQueryParameter("scope", SCOPE)
                .appendQueryParameter("action", "email")
                .appendQueryParameter("response_type", "code")
                .appendQueryParameter("access_type", "offline")
                // код из этого входа не нужен (vtfox получает свой по сессии), но без PKCE страница его не выдаст
                .appendQueryParameter("state", random(16))
                .appendQueryParameter("code_challenge", sha256(random(32)))
                .appendQueryParameter("code_challenge_method", "S256")
                .build().toString());
    }

    private void fail(String why) {
        failed = true;
        web.setVisibility(View.GONE);
        failText.setText(getString(R.string.login_fail, why));
        failBox.setVisibility(View.VISIBLE);
    }

    /**
     * Слушаем страницу и отвечаем на её вопросы, как это делает браузер. Повторный вызов безвреден.
     * Код из письма (или 2FA) принят, а доступ странице не выдан («Что-то пошло не так», 27.12: MT6580 и NX1) — сессия уже подтверждена, а тот доступ
     * нам не нужен: забираем её. Кроме отказов 138, 160, 170: там страница сама ведёт дальше (код, 2FA).
     * 29.12: новые аккаунты Mozilla заводит без пароля, и код проверяет другой запрос (passwordless/confirm_code) — окно его не ждало, повтор кода
     * давал «Неверный код». Путей много (пароль, без пароля, сброс, 2FA), поэтому не перечисляем: сессию берём из любого ответа, где она есть, а
     * подтверждена ли — сами спрашиваем у сервера раз в 5 с (session/status, ключ — как в fxa-auth-client/lib/bearer.ts).
     */
    private void hook() {
        if (failed) return;
        web.evaluateJavascript("(function(n,T){if(window.__vt||location.host!=='" + HOST + "')return;window.__vt=1;"
                + "addEventListener('WebChannelMessageToChrome',function(e){try{"
                + "var d=typeof e.detail==='string'?JSON.parse(e.detail):e.detail,m=d&&d.message;"
                + "if(!m||d.id!=='account_updates')return;"
                + "var a=m.data||{},r={'fxaccounts:fxa_status':{clientId:'" + CLIENT + "',capabilities:{engines:[]}},"
                + "'fxaccounts:can_link_account':{ok:true},'fxaccounts:oauth_flow_is_active':{isActive:true}}[m.command];"
                + "if(r)setTimeout(function(){dispatchEvent(new CustomEvent('WebChannelMessageToContent',{detail:JSON.stringify("
                + "{id:d.id,message:{command:m.command,messageId:m.messageId,data:r}})}))},0);"
                + "if(m.command==='fxaccounts:login')got(a,!!a.verified);"
                + "if(m.command==='fxaccounts:oauth_login')vtlogin.verified(n);"
                + "}catch(x){}});"
                + "var f=window.fetch,ok=false,busy=0,next=0,api='https://api.accounts.firefox.com/v1';"
                + "function got(a,v){var t=String(a.sessionToken);if(!/^[0-9a-f]{64}$/i.test(t))return;if(t!==T){T=t;ok=false;next=0;}vtlogin.login(n,String(a.uid),t,v);}"
                // подтверждена ли сессия: письмо, 2FA — всё равно каким путём; на отказ — пауза 30 с, ответа нет 20 с — спрашиваем заново
                + "function ask(){var i=Date.now();if(!T||i-busy<20000||i<next)return;busy=i;var t=T,b=new Uint8Array(t.match(/../g).map(function(x){return parseInt(x,16);}));"
                + "crypto.subtle.importKey('raw',b,'HKDF',false,['deriveBits']).then(function(k){return crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',"
                + "salt:new Uint8Array(0),info:new TextEncoder().encode('identity.mozilla.com/picl/v1/sessionToken')},k,256);}).then(function(d){"
                + "var h=Array.from(new Uint8Array(d),function(x){return(x+256).toString(16).slice(1);}).join('');"
                + "return f.call(window,api+'/session/status',{headers:{authorization:'Bearer fxs_'+h}});}).then(function(r){if(!r.ok)throw 0;return r.json();})"
                + ".then(function(j){var d=j.details||{};if(t===T&&d.verified===true&&d.sessionVerificationMeetsMinimumAAL!==false)vtlogin.verified(n);})"
                + ".catch(function(){next=Date.now()+30000;}).then(function(){if(busy===i)busy=0;});}"
                + "setInterval(ask,5000);"
                + "window.fetch=function(u){var s=String(u&&u.url||u).split('?')[0],p=f.apply(this,arguments);"
                + "var no=function(c,e){vtlogin.refused(n,c,e);if(ok&&[138,160,170].indexOf(e)<0)vtlogin.verified(n);};"
                + "if(/\\/session\\/verify(_code|\\/totp|\\/recoveryCode)$/.test(s))p.then(function(r){if(r.ok)return r.clone().json().then("
                + "function(j){if(j.success!==false)ok=true;});}).catch(function(){});"
                + "if(s.indexOf(api)===0)p.then(function(r){if(r.ok)return r.clone().json().then(function(j){"
                + "if(j&&j.uid&&j.sessionToken)got(j,j.verified===true&&!j.verificationMethod);});"
                + "if(!/\\/oauth\\/authorization$/.test(s))return r.clone().json().catch(function(){return{};}).then(function(j){"
                + "vtlogin.failed(n,s.slice(api.length),r.status,j.errno|0);});}).catch(function(){});"
                + "if(/\\/oauth\\/authorization$/.test(s))p.then(function(r){if(!r.ok)r.clone().json().then("
                + "function(j){no(r.status,j.errno|0);},function(){no(r.status,0);});},function(){no(0,0);});"
                + "return p;};})('" + nonce + "','" + token + "')", null);
    }

    private final class Channel {
        @JavascriptInterface
        public void login(String n, String uid, String key, boolean ok) {
            if (!nonce.equals(n) || !uid.matches("[0-9a-fA-F]{32}") || !key.matches("[0-9a-fA-F]{64}")) return;
            runOnUiThread(() -> {
                token = key;
                session = "{\"uid\":\"" + uid + "\",\"session_token\":\"" + key + "\"}";
                if (ok) done();
            });
        }

        /** Только в logcat: чем именно ответили на запрос доступа (0 — сеть); обрыв от закрытия окна не в счёт. */
        @JavascriptInterface
        public void refused(String n, int http, int errno) {
            if (nonce.equals(n)) runOnUiThread(() -> { if (!leaving) Log.w(MainActivity.TAG, "вход: доступ странице не выдан, HTTP " + http + ", errno " + errno); });
        }

        /** Только в logcat: какой запрос страницы не прошёл — путь без адреса почты и кода. */
        @JavascriptInterface
        public void failed(String n, String path, int http, int errno) {
            if (nonce.equals(n) && path.matches("[A-Za-z_/]{1,60}")) Log.w(MainActivity.TAG, "вход: " + path + " — HTTP " + http + ", errno " + errno);
        }

        /** Код из письма или 2FA введён — Mozilla выдала доступ к VPN, сессия подтверждена. */
        @JavascriptInterface
        public void verified(String n) {
            if (nonce.equals(n)) runOnUiThread(() -> { if (session != null) done(); });
        }
    }

    private void done() {
        if (leaving || isFinishing()) return;
        RESULT.set(session);
        setResult(RESULT_OK);
        leave();
    }

    /**
     * Стереть копию сессии на странице и закрыться. Чистит сама страница: WebStorage.deleteOrigin localStorage не трогает
     * (23.12, WebView 161). Из аккаунта не выходим — это убило бы и сессию модуля.
     */
    private void leave() {
        if (leaving) return;
        leaving = true;
        web.postDelayed(this::finish, 1500);   // страница не отвечает — закрыться всё равно
        web.evaluateJavascript("if(location.host==='" + HOST + "'){localStorage.clear();sessionStorage.clear()}", v -> {
            web.loadUrl("about:blank");
            finish();
        });
    }

    @Override protected void onPause() { super.onPause(); web.onPause(); web.pauseTimers(); }
    @Override protected void onResume() { super.onResume(); web.resumeTimers(); web.onResume(); }

    @Override
    public void onBackPressed() {
        if (!failed && web.canGoBack()) web.goBack();
        else leave();
    }

    @Override
    protected void onDestroy() {
        CookieManager.getInstance().removeAllCookies(null);
        web.destroy();
        super.onDestroy();
    }

    private static String random(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b64(b);
    }

    private static String sha256(String s) {
        try {
            return b64(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);   // есть в любом Android
        }
    }

    private static String b64(byte[] b) { return Base64.encodeToString(b, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP); }
}
