package com.vodia.mcp.devicekey;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

// Fingerprint or face sign-in for the Vodia MCP app. Each server gets its own P-256 key in the
// Android Keystore (in the phone's secure hardware where it has one). The key signs only after a
// strong fingerprint or face check. Only the public key goes to the server.
@CapacitorPlugin(name = "DeviceKey")
public class DeviceKeyPlugin extends Plugin {

    private static final String STORE = "AndroidKeyStore";
    private static final int STRONG = BiometricManager.Authenticators.BIOMETRIC_STRONG;

    private String alias(PluginCall call) {
        String account = call.getString("account");
        if (account == null || account.isEmpty() || account.length() > 300) return null;
        return "com.vodia.mcp.devicekey." + account;
    }

    private static String b64(byte[] data) {
        return Base64.encodeToString(data, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
    }

    @PluginMethod
    public void available(PluginCall call) {
        boolean ok = BiometricManager.from(getContext()).canAuthenticate(STRONG) == BiometricManager.BIOMETRIC_SUCCESS;
        JSObject result = new JSObject();
        result.put("available", ok);
        result.put("name", "fingerprint");
        call.resolve(result);
    }

    @PluginMethod
    public void create(PluginCall call) {
        String alias = alias(call);
        if (alias == null) { call.reject("Missing account"); return; }
        try {
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            if (store.containsAlias(alias)) store.deleteEntry(alias);
            KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
            else spec.setUserAuthenticationValidityDurationSeconds(-1);
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE);
            generator.initialize(spec.build());
            byte[] publicKey = generator.generateKeyPair().getPublic().getEncoded();
            JSObject result = new JSObject();
            result.put("publicKey", b64(publicKey));
            call.resolve(result);
        } catch (Exception error) {
            call.reject("This phone can't keep a fingerprint key. Set a screen lock and fingerprint first.");
        }
    }

    @PluginMethod
    public void sign(PluginCall call) {
        String alias = alias(call), challenge = call.getString("challenge");
        if (alias == null || challenge == null) { call.reject("Missing account or challenge"); return; }
        final byte[] data;
        final Signature signature;
        try {
            data = Base64.decode(challenge, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            PrivateKey key = (PrivateKey) store.getKey(alias, null);
            if (key == null) { call.reject("No fingerprint key on this phone", "MISSING"); return; }
            signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(key);
        } catch (android.security.keystore.KeyPermanentlyInvalidatedException error) {
            call.reject("Fingerprints changed on this phone. Sign in another way, then turn it on again.", "MISSING");
            return;
        } catch (Exception error) {
            call.reject("No fingerprint key on this phone", "MISSING");
            return;
        }
        String reason = call.getString("reason", "Sign in to Vodia MCP");
        getActivity().runOnUiThread(() -> {
            BiometricPrompt prompt = new BiometricPrompt((FragmentActivity) getActivity(), ContextCompat.getMainExecutor(getContext()),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        try {
                            Signature ready = result.getCryptoObject().getSignature();
                            ready.update(data);
                            JSObject answer = new JSObject();
                            answer.put("signature", b64(ready.sign()));
                            call.resolve(answer);
                        } catch (Exception error) {
                            call.reject("That didn't work. Try again, or sign in another way.", "FAILED");
                        }
                    }

                    @Override
                    public void onAuthenticationError(int code, CharSequence message) {
                        boolean cancelled = code == BiometricPrompt.ERROR_USER_CANCELED || code == BiometricPrompt.ERROR_NEGATIVE_BUTTON || code == BiometricPrompt.ERROR_CANCELED;
                        call.reject(cancelled ? "Cancelled" : message.toString(), cancelled ? "CANCELLED" : "FAILED");
                    }
                });
            BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                .setTitle("Vodia MCP")
                .setSubtitle(reason)
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(STRONG)
                .build();
            prompt.authenticate(info, new BiometricPrompt.CryptoObject(signature));
        });
    }

    @PluginMethod
    public void remove(PluginCall call) {
        String alias = alias(call);
        if (alias == null) { call.reject("Missing account"); return; }
        try {
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            if (store.containsAlias(alias)) store.deleteEntry(alias);
        } catch (Exception ignored) {
            // Nothing to remove.
        }
        call.resolve();
    }
}
