# R8 full-mode DEX obfuscation — repacks classes, strips debug/line metadata, and applies confusable identifiers
-repackageclasses 'I.l'
-allowaccessmodification
-overloadaggressively
-mergeinterfacesaggressively
-obfuscationdictionary proguard-dict.txt
-classobfuscationdictionary proguard-dict.txt
-packageobfuscationdictionary proguard-dict.txt
-renamesourcefileattribute ""
-keepattributes Signature,RuntimeVisibleAnnotations,JavascriptInterface

# IntegrityGuard validates exact class/method structure of MainActivity, ComponentActivity, and ComposeView
-keep class com.example.MainActivity {
    public <init>();
    protected void onCreate(android.os.Bundle);
    protected void onResume();
}
-keepnames class androidx.activity.ComponentActivity
-keepnames class androidx.compose.ui.platform.ComposeView
-keep class com.example.service.PythonRunnerService

# Keep ONLY JNI NativeShieldBridge stub and @Keep POJO data models (obfuscate all repositories, vaults & guards)
-keep class com.example.security.NativeShieldBridge { *; }
-keep class com.chaquo.python.** { *; }
-dontwarn com.chaquo.python.**
-keep @androidx.annotation.Keep class com.example.firebase.* { *; }
-keepclassmembers @androidx.annotation.Keep class com.example.firebase.* { *; }
-keep class com.google.android.play.core.integrity.** { *; }
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# Strip all debug/info/error logs and source line leakage in release DEX
-optimizationpasses 9
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
    public static int wtf(...);
}
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
