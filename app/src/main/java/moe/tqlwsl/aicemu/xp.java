package moe.tqlwsl.aicemu;

import android.app.Application;
import android.util.Log;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class xp implements IXposedHookLoadPackage {
    private static final String TAG = "[AICEmu-PmmHook] ";
    private static volatile boolean nativeLoaded;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!"com.android.nfc".equals(lpparam.packageName)) return;
        log("Loaded com.android.nfc; installing early hooks");

        try {
            XposedHelpers.findAndHookMethod("com.android.nfc.NfcApplication", lpparam.classLoader,
                "onCreate", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        Application application = (Application) param.thisObject;
                        log("NfcApplication#onCreate before NFC initialization");
                        loadNativeLibrary(application);
                    }
                });
            log("Hook installed: NfcApplication#onCreate (before)");
        } catch (Throwable error) {
            log("Hook failed: NfcApplication#onCreate: " + error);
        }

        hookBooleanValidator(lpparam, "android.nfc.cardemulation.NfcFCardEmulation", "isValidNfcid2");
        hookBooleanValidator(lpparam, "android.nfc.cardemulation.NfcFCardEmulation", "isValidSystemCode");
    }

    private static synchronized void loadNativeLibrary(Application application) {
        if (nativeLoaded) {
            log("libpmm.so already loaded");
            return;
        }

        String libraryDirectory = application.getApplicationInfo().nativeLibraryDir;
        if (libraryDirectory == null || libraryDirectory.isEmpty()) {
            log("Cannot load libpmm.so: nativeLibraryDir is empty");
            return;
        }
        String path = libraryDirectory + "/libpmm.so";
        ClassLoader appClassLoader = application.getClassLoader();
        log("Loading libpmm.so before NFC initialization: " + path);

        try {
            Object error = XposedHelpers.callMethod(Runtime.getRuntime(), "nativeLoad", path, appClassLoader);
            if (error != null && !error.toString().isEmpty()) {
                throw new UnsatisfiedLinkError(error.toString());
            }
            nativeLoaded = true;
            log("Loaded libpmm.so through Runtime.nativeLoad");
        } catch (Throwable nativeLoadError) {
            log("Runtime.nativeLoad failed: " + nativeLoadError);
            try {
                System.load(path);
                nativeLoaded = true;
                log("Loaded libpmm.so through System.load");
            } catch (Throwable systemLoadError) {
                log("System.load failed for " + path + ": " + systemLoadError);
            }
        }
    }

    private static void hookBooleanValidator(XC_LoadPackage.LoadPackageParam lpparam,
                                             String className, String methodName) {
        try {
            XposedHelpers.findAndHookMethod(className, lpparam.classLoader, methodName,
                String.class, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        log("Accepted " + methodName + ": " + param.args[0]);
                        param.setResult(Boolean.TRUE);
                    }
                });
            log("Hook installed: " + className + "#" + methodName);
        } catch (Throwable error) {
            log("Hook unavailable: " + className + "#" + methodName + ": " + error);
        }
    }

    private static void log(String message) {
        String line = TAG + message;
        XposedBridge.log(line);
        Log.i("AICEmu-Xposed", line);
    }
}
