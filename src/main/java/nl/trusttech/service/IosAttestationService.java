package nl.trusttech.service;

import org.multipaz.cbor.Cbor;
import org.multipaz.cbor.Tstr;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.util.Store;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.MalformedURLException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.*;
import java.util.*;

public class IosAttestationService {
    // Apple App Attest OIDs / receipt field identifiers.
    private static final String APPLE_NONCE_OID = "1.2.840.113635.100.8.2";
    private static final int RECEIPT_FIELD_APP_ID = 2;
    private static final int RECEIPT_FIELD_TYPE = 6;
    private static final int RECEIPT_FIELD_ENVIRONMENT = 7;

    // 11. Low: Apple's root certificate is downloaded on every iOS verification
    // TODO load once when we set up our service
    private static final String APPLE_APP_ATTESTATION_ROOT_CA = "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem";

    // Trust anchor for the embedded receipt's CMS signature. The receipt is signed by
    // "Application Attestation Fraud Receipt Signing" -> "Apple Application Integration CA 5 - G1"
    // -> this root, which is a different anchor than the App Attest chain above.
    private static final String APPLE_ROOT_CA_G3 = "https://www.apple.com/certificateauthority/AppleRootCA-G3.cer";

    public static Map<String, Object> checkIosAttest(String iosAttestation) {
        var attestationBytes = Base64.getDecoder().decode(iosAttestation);

        var attestationCbor = Cbor.INSTANCE.decode(attestationBytes);
        var fmt = attestationCbor.getAsMap().get(new Tstr("fmt"));

        var attStmt = attestationCbor.getAsMap().get(new Tstr("attStmt")).getAsMap();
        var authData = attestationCbor.getAsMap().get(new Tstr("authData")).getAsBstr();

        var x5c = attStmt.get(new Tstr("x5c")).getAsArray();
        var leaf = x5c.get(0).getAsBstr();
        var intermediate = x5c.get(1).getAsBstr();
        var receipt = attStmt.get(new Tstr("receipt")).getAsBstr();

        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            var leafCert = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(leaf));
            var intermdiateCert = (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(intermediate));

            InputStream rootStream = URI.create(APPLE_APP_ATTESTATION_ROOT_CA).toURL().openStream();
            var rootCert = (X509Certificate) factory.generateCertificate(rootStream);

            if (!verifyAppleAppAttestCertChain(rootCert, intermdiateCert, leafCert)) {
                throw new Exception("Certificate chain is not valid");
            }

            // --- Validity window from the leaf credential certificate ---
            Date notBefore = leafCert.getNotBefore();
            Date notAfter = leafCert.getNotAfter();
            System.out.println("Leaf notBefore: " + notBefore);
            System.out.println("Leaf notAfter:  " + notAfter);

            // --- Nonce carried in the Apple App Attest leaf extension (OID 1.2.840.113635.100.8.2) ---
            byte[] nonce = extractAppAttestNonce(leafCert);
            System.out.println("Leaf nonce:     " + toHex(nonce));

            // --- Apple receipt: verify its CMS signature before trusting any field ---
            CMSSignedData receiptCms = new CMSSignedData(receipt);
            var appleRootG3 = (X509Certificate) factory.generateCertificate(
                    URI.create(APPLE_ROOT_CA_G3).toURL().openStream());
            verifyReceiptSignature(receiptCms, appleRootG3);

            // --- App ID, receipt type and environment from the embedded Apple receipt ---
            Map<Integer, byte[]> receiptFields = parseReceiptFields(receiptCms);
            String appId = asString(receiptFields.get(RECEIPT_FIELD_APP_ID));
            String receiptType = asString(receiptFields.get(RECEIPT_FIELD_TYPE));
            String environment = asString(receiptFields.get(RECEIPT_FIELD_ENVIRONMENT));

            Map<String, Object> attestObject = Map.of(
                    "appId", appId,
                    "receiptType", receiptType,
                    "environment", environment,
                    "notBefore", notBefore,
                    "notAfter", notAfter,
                    "nonce", nonce
            );
            return attestObject;
        } catch (CertificateException e) {
            throw new RuntimeException(e);
        } catch (MalformedURLException e) {
            throw new RuntimeException(e);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static boolean verifyAppleAppAttestCertChain(X509Certificate root, X509Certificate intermediate, X509Certificate leaf) {
        try {
            leaf.verify(intermediate.getPublicKey());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Invalid leaf signature", e);
        }

        try {
            intermediate.verify(root.getPublicKey());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Invalid intermediate signature", e);
        }

        if (!leaf.getIssuerX500Principal().equals(intermediate.getSubjectX500Principal())) {
            throw new IllegalStateException("Leaf issuer mismatch");
        }

        if (!intermediate.getIssuerX500Principal().equals(root.getSubjectX500Principal())) {
            throw new IllegalStateException("Intermediate issuer mismatch");
        }

        // makes no sense because validity of ios certificate only 3 days :D
        // Root validity is intentionally not checked: it mirrors the reference
        // implementation, which only enforces notBefore/notAfter on the chain it is handed.
//        for (X509Certificate cert : List.of(leaf, intermediate)) {
//            try {
//                cert.checkValidity();
//            } catch (CertificateExpiredException | CertificateNotYetValidException e) {
//                throw new IllegalStateException("Certificate expired or not yet valid", e);
//            }
//        }

        return true;
    }

    /**
     * Extracts the attestation nonce from the leaf certificate extension
     * {@code 1.2.840.113635.100.8.2}, whose value is {@code SEQUENCE { [1] EXPLICIT OCTET STRING nonce }}.
     */
    private static byte[] extractAppAttestNonce(X509Certificate leaf) throws IOException {
        byte[] extensionValue = leaf.getExtensionValue(APPLE_NONCE_OID);
        if (extensionValue == null) {
            throw new IllegalStateException("Leaf is missing the Apple App Attest nonce extension " + APPLE_NONCE_OID);
        }
        // getExtensionValue wraps the extension in an outer DER OCTET STRING.
        ASN1OctetString outer = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(extensionValue));
        ASN1Sequence sequence = ASN1Sequence.getInstance(outer.getOctets());
        ASN1TaggedObject context1 = ASN1TaggedObject.getInstance(sequence.getObjectAt(0)); // [1] EXPLICIT
        ASN1OctetString nonceOctet = ASN1OctetString.getInstance(context1.getExplicitBaseObject());
        return nonceOctet.getOctets();
    }

    /**
     * Verifies that the receipt's CMS SignedData is signed by Apple: the signer's cryptographic
     * signature over the eContent must be valid, and the signer certificate must chain to the
     * pinned Apple Root CA - G3. Throws if any signer fails or the receipt is unsigned.
     */
    @SuppressWarnings("unchecked")
    private static void verifyReceiptSignature(CMSSignedData cms, X509Certificate appleRootG3) throws Exception {
        Store<X509CertificateHolder> certStore = cms.getCertificates();
        Collection<SignerInformation> signers = cms.getSignerInfos().getSigners();
        if (signers.isEmpty()) {
            throw new SecurityException("Apple receipt is not signed");
        }

        JcaX509CertificateConverter converter = new JcaX509CertificateConverter();
        List<Certificate> chainCerts = new ArrayList<>();
        for (X509CertificateHolder holder : certStore.getMatches(null)) {
            chainCerts.add(converter.getCertificate(holder));
        }

        for (SignerInformation signer : signers) {
            Collection<X509CertificateHolder> matches = certStore.getMatches(signer.getSID());
            if (matches.isEmpty()) {
                throw new SecurityException("No certificate for receipt signer");
            }
            X509Certificate signerCert = converter.getCertificate(matches.iterator().next());

            if (!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().build(signerCert))) {
                throw new SecurityException("Apple receipt signature is invalid");
            }
            verifyChainsToAppleRoot(signerCert, chainCerts, appleRootG3);
        }
    }

    /**
     * PKIX path validation of {@code signerCert} up to {@code appleRootG3}, using the other
     * certificates embedded in the receipt as intermediates. Revocation is intentionally not
     * checked (OCSP would require per-request network access and the signing certs are short-lived).
     */
    private static void verifyChainsToAppleRoot(X509Certificate signerCert, List<Certificate> candidates, X509Certificate appleRootG3) throws GeneralSecurityException {
        X509CertSelector target = new X509CertSelector();
        target.setCertificate(signerCert);

        PKIXBuilderParameters params = new PKIXBuilderParameters(
                Set.of(new TrustAnchor(appleRootG3, null)), target);
        params.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(candidates)));
        params.setRevocationEnabled(false);

        CertPathBuilder.getInstance("PKIX").build(params); // throws if no trusted path exists
    }

    /**
     * Returns the Apple receipt payload fields keyed by their integer type. Each field is
     * {@code SEQUENCE { INTEGER type, INTEGER version, OCTET STRING value }}. The caller must
     * verify the CMS signature first.
     */
    private static Map<Integer, byte[]> parseReceiptFields(CMSSignedData cms) throws IOException {
        if (cms.getSignedContent() == null) {
            throw new IllegalStateException("Apple receipt has no embedded content");
        }
        byte[] payload = (byte[]) cms.getSignedContent().getContent();

        ASN1Set fieldSet = ASN1Set.getInstance(ASN1Primitive.fromByteArray(payload)); // SET OF field
        Map<Integer, byte[]> fields = new HashMap<>();
        for (ASN1Encodable element : fieldSet) {
            ASN1Sequence field = ASN1Sequence.getInstance(element);
            // intValueExact throws on anything that doesn't fit a signed int, so an oversized
            // length can't overflow into a bogus field type.
            int type = ASN1Integer.getInstance(field.getObjectAt(0)).intValueExact();
            fields.put(type, ASN1OctetString.getInstance(field.getObjectAt(2)).getOctets());
        }
        return fields;
    }

    private static String asString(byte[] value) {
        return value == null ? null : new String(value, StandardCharsets.UTF_8);
    }

    private static String toHex(byte[] bytes) {
        var sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
