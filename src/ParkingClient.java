
import sun.security.pkcs10.PKCS10;
import java.io.*;
import java.net.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Scanner;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class ParkingClient {
    private static final String SERVER_ADDRESS = "127.0.0.1";
    private static final int SERVER_PORT = 3000;
    private static SecretKey sessionKey;
    private static SecretKey sessionKey2;
    private static PublicKey serverPublicKey;
    private static KeyPair clientKeyPair;

    public static void main(String[] args) {
        try (Socket socket = new Socket(SERVER_ADDRESS, SERVER_PORT);
             BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
             PrintWriter out = new PrintWriter(socket.getOutputStream(), true)) {

            // استلام مفتاح الجلسة
            String encodedKey = in.readLine();
            sessionKey = new SecretKeySpec(Base64.getDecoder().decode(encodedKey), "AES");

            clientKeyPair = generateKeyPair(); // توليد زوج مفاتيح للعميل

            // استلام المفتاح العام للسيرفر
            String encodedServerPublicKey = in.readLine();
            byte[] serverPublicKeyBytes = Base64.getDecoder().decode(encodedServerPublicKey);
            serverPublicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(serverPublicKeyBytes));
            System.out.println("Received server public key.");

            Scanner scanner = new Scanner(System.in);
            while (true) {
                System.out.println("Choose an option:");
                System.out.println("1. Create Account");
                System.out.println("2. Login");
                System.out.println("3. Reserve Parking Spot");
                System.out.println("4. Make Payment");
                System.out.println("5. Certificate");
                System.out.println("6. Exit");

                int choice = scanner.nextInt();
                scanner.nextLine();

                switch (choice) {
                    case 1:
                        System.out.print("Enter full name: ");
                        String fullName = SecurityHelper.sanitizeInput(scanner.nextLine());
                        System.out.print("Enter user type (Employee/Visitor): ");
                        String userType = SecurityHelper.sanitizeInput(scanner.nextLine());
                        System.out.print("Enter phone number: ");
                        String phoneNumber = SecurityHelper.sanitizeInput(scanner.nextLine());
                        System.out.print("Enter car plate: ");
                        String carPlate = SecurityHelper.sanitizeInput(scanner.nextLine());
                        System.out.print("Enter password: ");
                        String password = SecurityHelper.sanitizeInput(scanner.nextLine());

                        out.println("CREATE_ACCOUNT;" + fullName + ";" + userType + ";" + phoneNumber + ";" + carPlate + ";" + password);
                        System.out.println("Server response: " + in.readLine());
                        break;


                    case 2:
                        System.out.print("Enter full name: ");
                        fullName = scanner.nextLine();
                        System.out.print("Enter password: ");
                        password = scanner.nextLine();

                        out.println("LOGIN;" + fullName + ";" + password);
                        System.out.println("Server response: " + in.readLine());
                        break;

                    case 3:
                        System.out.print("Enter spot number: ");
                        String spotNumber = scanner.nextLine();
                        System.out.print("Enter reservation date (YYYY-MM-DD): ");
                        String reservationDate = scanner.nextLine();
                        System.out.print("Enter reservation time (HH:MM): ");
                        String reservationTime = scanner.nextLine();

                        String reservationData = spotNumber + ";" + reservationDate + ";" + reservationTime;
                        String encryptedData = SecurityHelper.encrypt(reservationData, sessionKey);

                        out.println("RESERVE_SPOT;" + encryptedData);
                        String encryptedResponse = in.readLine();
                        String signedResponse = SecurityHelper.decrypt(encryptedResponse, sessionKey);

                        String[] responseParts = signedResponse.split(";");
                        String serverResponse = responseParts[0];
                        byte[] signature = Base64.getDecoder().decode(responseParts[1]);

                        if (verifySignature(serverResponse, signature, serverPublicKey)) {
                            System.out.println("Verified response: " + serverResponse);
                        } else {
                            System.out.println("Signature verification failed.");
                        }
                        break;

                    case 4:
                        System.out.print("Enter payment amount: ");
                        String amount = scanner.nextLine();
                        System.out.print("Enter payment method: ");
                        String method = scanner.nextLine();

                        sessionKey2 = SecurityHelper.generateSessionKey();
                        String sessionKeyEncrypted = Base64.getEncoder().encodeToString(encryptWithPublicKey(sessionKey2.getEncoded(), serverPublicKey));

                        String paymentData = "Amount:" + amount + ";Method:" + method;
                        String encryptedPaymentData = SecurityHelper.encrypt(paymentData, sessionKey2);

                        out.println("PAYMENT;" + sessionKeyEncrypted + ";" + encryptedPaymentData);

                        String encryptedResponse1 = in.readLine();
                        String signedResponse1 = SecurityHelper.decrypt(encryptedResponse1, sessionKey2);

                        String[] responseParts1 = signedResponse1.split(";");
                        String serverResponse1 = responseParts1[0];
                        byte[] signature1 = Base64.getDecoder().decode(responseParts1[1]);

                        if (verifySignature(serverResponse1, signature1, serverPublicKey)) {
                            System.out.println("Verified response: " + serverResponse1);
                        } else {
                            System.out.println("Signature verification failed.");
                        }
                        break;
                    case 5:
                        System.out.print("Enter full name: ");
                        fullName = scanner.nextLine();
                        System.out.print("Enter password: ");
                        password = scanner.nextLine();

                        KeyPair keyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
                        PKCS10 csr = SecurityHelper.generateCSR(fullName, keyPair);
                        String encodedCSR = Base64.getEncoder().encodeToString(csr.getEncoded());
                        System.out.println("Generated CSR: " + encodedCSR);

                        out.println("CERTIFICATE_REQUEST;" + encodedCSR);
                        String certBytes = in.readLine();
                        System.out.println("Received Certificate: " + certBytes);

                        if (!"NULL".equals(certBytes)) {
                            try {
                                byte[] decodedCertBytes = Base64.getDecoder().decode(certBytes);
                                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                                X509Certificate certificate = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(decodedCertBytes));

                                DatabaseHelper.storeCertificate(fullName, decodedCertBytes);
                                System.out.println("Certificate received and stored successfully.");
                            } catch (IllegalArgumentException e) {
                                System.out.println("Error decoding certificate: " + e.getMessage());
                            }
                        } else {
                            System.out.println("Failed to receive valid certificate from server.");
                        }
                        break;





                    case 6:
                        System.out.println("Exiting...");
                        return;

                    default:
                        System.out.println("Invalid choice. Please try again.");
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(2048);
            return keyGen.generateKeyPair();
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate key pair", e);
        }
    }

    private static byte[] encryptWithPublicKey(byte[] data, PublicKey publicKey) {
        try {
            Cipher cipher = Cipher.getInstance("RSA");
            cipher.init(Cipher.ENCRYPT_MODE, publicKey);
            return cipher.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException("Failed to encrypt with public key", e);
        }
    }

    private static boolean verifySignature(String data, byte[] signatureBytes, PublicKey publicKey) {
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(publicKey);
            signature.update(data.getBytes());
            return signature.verify(signatureBytes);
        } catch (Exception e) {
            throw new RuntimeException("Failed to verify signature", e);
        }
    }
}
