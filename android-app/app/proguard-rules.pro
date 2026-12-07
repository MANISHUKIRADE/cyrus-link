# Pixel Gemini Bridge R8 / ProGuard rules
-keep class com.pixelgeminibridge.crypto.** { *; }
-keep class com.pixelgeminibridge.security.** { *; }
-keep class com.pixelgeminibridge.network.** { *; }

# Keep OkHttp / Kotlin coroutines internals
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**

# Keep ML Kit Barcode Scanning
-keep class com.google.mlkit.vision.barcode.** { *; }
