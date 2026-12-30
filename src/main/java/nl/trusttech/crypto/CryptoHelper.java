package nl.trusttech.crypto;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import nl.trusttech.storage.VerificationSession;
import org.multipaz.cbor.Cbor;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

import static org.multipaz.cbor.CborArrayKt.buildCborArray;
import static org.multipaz.cbor.CborMapKt.buildCborMap;

public final class CryptoHelper {

    private CryptoHelper() {}

    public static KeyPair generateKeys() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
        keyGen.initialize(new ECGenParameterSpec("secp256r1"));
        return keyGen.generateKeyPair();
    }

    public static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }


    public static VerificationSession getEncryptionInfo() throws Exception {
        KeyPair keyPair = generateKeys();

        var coseDataItem = KeyFormattingHelper.exportPublicKeyAsCose(keyPair.getPublic());
        var nonce = randomBytes(64);

        var encriptionInfoArray = buildCborArray( builder -> {
            builder.add("dcapi");

            var encriptionInfo = buildCborMap(mapBuilder -> {
                mapBuilder.put("nonce", nonce);
                mapBuilder.put("recipientPublicKey", coseDataItem);
                return null;
            });
            builder.add(encriptionInfo);
            return null;
        });


        var encriptionInfoArrayEncoded = Cbor.INSTANCE.encode(encriptionInfoArray);
        var encriptionInfoArrayEncodeBase64 = Base64.getUrlEncoder().encodeToString(encriptionInfoArrayEncoded);

        return new VerificationSession(
                encriptionInfoArrayEncodeBase64,
                keyPair.getPrivate().getEncoded(),
                keyPair.getPublic().getEncoded(),
                nonce);
    }


    public static byte[] sha256(byte[] input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    public static String thumbprint(JWK key) {
        try {
            return key.computeThumbprint().toString();
        } catch (JOSEException e) {
            throw new IllegalArgumentException("Unable to compute JWK thumbprint", e);
        }
    }

    public static boolean isSameKey(ECKey key, X509Certificate cert) {
        if (cert == null || !(cert.getPublicKey() instanceof ECPublicKey certKey)) {
            return false;
        }
        try {
            ECKey certJwk = new ECKey.Builder(Curve.forECParameterSpec(certKey.getParams()), certKey).build();
            return thumbprint(certJwk).equals(thumbprint(key));
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isSameKey(X509Certificate cert1, X509Certificate cert2) {
        if (cert1 == null || cert2 == null ) {
            return false;
        }

        try {
            return cert1.getPublicKey().equals(cert2.getPublicKey());
        } catch (Exception e) {
            return false;
        }
    }

    public static ECKey parseDidJwk(String did) {
        // did:jwk:<base64url(jwk)>, optionally followed by a DID URL fragment (#0)
        String encoded = did.substring("did:jwk:".length());
        int hash = encoded.indexOf('#');
        if (hash >= 0) {
            encoded = encoded.substring(0, hash);
        }
        try {
            String jwkJson = new String(Base64.getUrlDecoder().decode(encoded), StandardCharsets.UTF_8);
            return ECKey.parse(jwkJson).toPublicJWK();
        } catch (Exception e) {
            throw new RuntimeException("Invalid did:jwk issuer", e);
        }
    }


}
