# JNA looks up its own classes and the generated UniFFI bindings by reflection.
-dontwarn java.awt.*
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.* { public *; }
-keep class app.keylet.core.ffi.** { *; }
