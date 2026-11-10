# Exceptions are logged with Throwable.toString(), which includes the class name. Keep the names
# (shrinking and the rest of obfuscation still apply) so logs don't show obfuscated names.
-keepnames class * extends java.lang.Throwable
