# Keep BouncyCastle Ed25519 / X25519 JCA provider classes required by LanBridgeCrypto
-keep class org.bouncycastle.jce.provider.** { *; }
-keep class org.bouncycastle.jcajce.provider.** { *; }
-keep class org.bouncycastle.asn1.** { *; }
-keep class org.bouncycastle.crypto.** { *; }
-keep class org.bouncycastle.math.ec.rfc8032.** { *; }
-keep class org.bouncycastle.math.ec.rfc7748.** { *; }
-dontwarn org.bouncycastle.jsse.**
-dontwarn org.bouncycastle.pqc.**
-dontwarn javax.naming.**

# Keep AndroidX Credential Manager & Google Identity Services entrypoints for R8 release builds
-keep class androidx.credentials.** { *; }
-keep class com.google.android.libraries.identity.googleid.** { *; }

# SEC-14: Strip verbose and debug Android Log statements in production R8 release builds
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
}
