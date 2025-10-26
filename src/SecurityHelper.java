import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Date;

import sun.security.pkcs10.PKCS10;
import sun.security.x509.*;

public class SecurityHelper {
    public static String hashPassword(String password) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(password.getBytes());
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new RuntimeException("Failed to hash password", e);
        }
    }

    public static String encrypt(String data, SecretKey key) {
        try {
            Cipher cipher = Cipher.getInstance("AES");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] encryptedData = cipher.doFinal(data.getBytes());
            return Base64.getEncoder().encodeToString(encryptedData);
        } catch (Exception e) {
            throw new RuntimeException("Failed to encrypt data", e);
        }
    }

    public static String decrypt(String encryptedData, SecretKey key) {
        try {
            Cipher cipher = Cipher.getInstance("AES");
            cipher.init(Cipher.DECRYPT_MODE, key);
            byte[] decodedData = Base64.getDecoder().decode(encryptedData);
            return new String(cipher.doFinal(decodedData));
        } catch (Exception e) {
            throw new RuntimeException("Failed to decrypt data", e);
        }
    }

    public static SecretKey generateSessionKey() {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(128, new SecureRandom());
            return keyGen.generateKey();
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate session key", e);
        }
    }

    public static PKCS10 generateCSR(String userName, KeyPair keyPair) throws Exception {
        X500Name x500Name = new X500Name("CN=" + userName);
        PKCS10 csr = new PKCS10(keyPair.getPublic());
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(keyPair.getPrivate());
        csr.encodeAndSign(x500Name, signature);
        return csr;
    }

    public static X509Certificate generateCertificate(String csrStr, KeyPair caKeyPair, String caName) throws Exception {
        byte[] decodedCsr = Base64.getDecoder().decode(csrStr);
        PKCS10 csr = new PKCS10(decodedCsr);

        X509CertInfo certInfo = new X509CertInfo();
        Date now = new Date();
        Date expiry = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000L); // Valid for 1 year
        CertificateValidity interval = new CertificateValidity(now, expiry);

        certInfo.set(X509CertInfo.VALIDITY, interval);
        certInfo.set(X509CertInfo.SERIAL_NUMBER, new CertificateSerialNumber((int) (now.getTime() / 1000)));
        certInfo.set(X509CertInfo.SUBJECT, csr.getSubjectName());
        certInfo.set(X509CertInfo.KEY, new CertificateX509Key(csr.getSubjectPublicKeyInfo()));
        certInfo.set(X509CertInfo.VERSION, new CertificateVersion(CertificateVersion.V3));
        certInfo.set(X509CertInfo.ISSUER, new X500Name(caName));

        AlgorithmId algo = new AlgorithmId(AlgorithmId.sha256WithRSAEncryption_oid);
        certInfo.set(X509CertInfo.ALGORITHM_ID, new CertificateAlgorithmId(algo));

        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(caKeyPair.getPrivate());

        X509CertImpl cert = new X509CertImpl(certInfo);
        cert.sign(caKeyPair.getPrivate(), "SHA256withRSA");

        return cert;
    }


    public static String sanitizeInput(String input) {
        return input.replaceAll("[<>\"']", ""); // إزالة رموز خاصة لتجنب XSS
    }



}


