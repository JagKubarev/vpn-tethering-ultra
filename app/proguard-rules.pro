# методы моста зовёт страница по имени
-keepclassmembers class io.github.jagkubarev.vpntether.KsuBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keepclassmembers class io.github.jagkubarev.vpntether.LoginActivity$Channel {
    @android.webkit.JavascriptInterface <methods>;
}
