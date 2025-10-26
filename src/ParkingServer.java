import java.io.*;
import java.net.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class ParkingServer {
    private static final int PORT = 3000;
    private static final String DB_URL = "jdbc:sqlite:parking_system.db";
    private static final String CA_NAME = "CN=ParkingCA";

    private static SecretKey sessionKey;
    private static KeyPair serverKeyPair;
    private static KeyPair caKeyPair;

    public static void main(String[] args) throws NoSuchAlgorithmException {
        DatabaseHelper.initializeDatabase();
        DatabaseHelper.printAccounts(); // طباعة الحسابات على شاشة الخرج
        DatabaseHelper.printReservations(); // طباعة الحجوزات على شاشة الخرج
        DatabaseHelper.printActivityLog(); // طباعة سجل الأنشطة على شاشة الخرج
        sessionKey = generateSessionKey();
        serverKeyPair = generateKeyPair();
        caKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();

        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            serverSocket.setReuseAddress(true);
            System.out.println("Server is running on port " + PORT + "...");

            while (true) {
                Socket clientSocket = serverSocket.accept();
                System.out.println("Client connected: " + clientSocket.getInetAddress());
                new Thread(() -> handleClient(clientSocket)).start();
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    private static void handleClient(Socket clientSocket) {
        try (BufferedReader in = new BufferedReader(new InputStreamReader(clientSocket.getInputStream()));
             PrintWriter out = new PrintWriter(clientSocket.getOutputStream(), true)) {

            // إرسال مفتاح الجلسة إلى العميل
            String encodedKey = Base64.getEncoder().encodeToString(sessionKey.getEncoded());
            out.println(encodedKey);

            // إرسال المفتاح العام للسيرفر إلى العميل
            String encodedServerPublicKey = Base64.getEncoder().encodeToString(serverKeyPair.getPublic().getEncoded());
            out.println(encodedServerPublicKey);
            System.out.println("Sent server public key to client.");

            String request;
            while ((request = in.readLine()) != null) {
                System.out.println("Received request: " + request);

                if (request.startsWith("CREATE_ACCOUNT")) {
                    String[] parts = request.split(";");
                    if (parts.length == 6) {
                        // تعقيم البيانات المدخلة لتجنب هجمات SQL Injection
                        String fullName = parts[1].replaceAll("[^a-zA-Z0-9\\s]", "");
                        String userType = parts[2].replaceAll("[^a-zA-Z0-9\\s]", "");
                        String phoneNumber = parts[3].replaceAll("[^0-9]", "");
                        String carPlate = parts[4].replaceAll("[^a-zA-Z0-9]", "");
                        String password = SecurityHelper.sanitizeInput(parts[5]);

                        String hashedPassword = SecurityHelper.hashPassword(password);


                        if (DatabaseHelper.createAccount(fullName, userType, phoneNumber, carPlate, hashedPassword)) {
                            out.println("Account created successfully.");
                        } else {
                            out.println("Failed to create account.");
                        }
                    } else {
                        out.println("Invalid request format.");
                    }
                } else if (request.startsWith("LOGIN")) {
                    String[] parts = request.split(";");
                    if (parts.length == 3) {
                        // تعقيم البيانات المدخلة لتجنب هجمات SQL Injection
                        String fullName = parts[1].replaceAll("[^a-zA-Z0-9\\s]", "");
                        String password = SecurityHelper.sanitizeInput(parts[2]);
                        String hashedPassword = SecurityHelper.hashPassword(password);

                        if (DatabaseHelper.authenticateUser(fullName, hashedPassword)) {
                            out.println("Login successful.");
                        } else {
                            out.println("Invalid username or password.");
                        }
                    } else {
                        out.println("Invalid request format.");
                    }
                } else if (request.startsWith("RESERVE_SPOT")) {
                    String[] parts = request.split(";");
                    if (parts.length == 2) {
                        String encryptedData = parts[1];
                        String decryptedData = SecurityHelper.decrypt(encryptedData, sessionKey);
                        System.out.println("Decrypted reservation data: " + decryptedData);

                        String[] reservationDetails = decryptedData.split(";");
                        if (reservationDetails.length == 3) {
                            // تعقيم البيانات المدخلة لتجنب هجمات SQL Injection
                            String spotNumber = reservationDetails[0].replaceAll("[^0-9]", "");
                            String reservationDate = reservationDetails[1].replaceAll("[^0-9\\-]", "");
                            String reservationTime = reservationDetails[2].replaceAll("[^0-9\\:]", "");
                            if (DatabaseHelper.reserveSpot(spotNumber, reservationDate, reservationTime)) {
                                String response = "Reservation successful.";
                                byte[] signature = signData(response, serverKeyPair.getPrivate());
                                DatabaseHelper.logActivity("Reservation", response, signature);

                                String signedResponse = response + ";" + Base64.getEncoder().encodeToString(signature);
                                String encryptedResponse = SecurityHelper.encrypt(signedResponse, sessionKey);
                                out.println(encryptedResponse);
                            } else {
                                out.println("Reservation failed.");
                            }
                        }
                    }
                } else if (request.startsWith("PAYMENT")) {
                    String[] parts = request.split(";");
                    if (parts.length == 3) {
                        String encryptedSessionKey = parts[1];
                        String encryptedPaymentData = parts[2];
                        byte[] decodedEncryptedSessionKey = Base64.getDecoder().decode(encryptedSessionKey);
                        byte[] sessionKeyBytes = decryptWithPrivateKey(decodedEncryptedSessionKey, serverKeyPair.getPrivate());
                        SecretKey paymentSessionKey = new SecretKeySpec(sessionKeyBytes, "AES");

                        String paymentData = SecurityHelper.decrypt(encryptedPaymentData, paymentSessionKey);
                        System.out.println("Decrypted payment data: " + paymentData);

                        String response = "Payment successful.";
                        byte[] signature = signData(response, serverKeyPair.getPrivate());
                        DatabaseHelper.logActivity("Payment", response, signature);

                        String signedResponse = response + ";" + Base64.getEncoder().encodeToString(signature);
                        String encryptedResponse = SecurityHelper.encrypt(signedResponse, paymentSessionKey);
                        out.println(encryptedResponse);
                    }
                } else if (request.startsWith("CERTIFICATE_REQUEST")) {
                    // Receive CSR from client
                    String csr = request.split(";")[1];
                    System.out.println("Received CSR: " + csr);

                    // Generate signed certificate
                    try {
                        X509Certificate certificate = SecurityHelper.generateCertificate(csr, caKeyPair, CA_NAME);
                        if (certificate != null) {
                            String encodedCertificate = Base64.getEncoder().encodeToString(certificate.getEncoded());
                            System.out.println("Generated Certificate: " + encodedCertificate);

                            // Send signed certificate back to client
                            out.println(encodedCertificate);
                            System.out.println("Certificate signed and sent to client.");
                        } else {
                            System.out.println("Failed to generate certificate.");
                            out.println("NULL");
                        }
                    } catch (Exception e) {
                        System.out.println("Error generating certificate: " + e.getMessage());
                        e.printStackTrace();
                        out.println("NULL");
                    }
                }



                else {
                    out.println("Unknown request.");

                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static SecretKey generateSessionKey() {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(128, new SecureRandom());
            return keyGen.generateKey();
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate session key", e);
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

    private static byte[] decryptWithPrivateKey(byte[] data, PrivateKey privateKey) {
        try {
            Cipher cipher = Cipher.getInstance("RSA");
            cipher.init(Cipher.DECRYPT_MODE, privateKey);
            return cipher.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException("Failed to decrypt with private key", e);
        }
    }

    private static byte[] signData(String data, PrivateKey privateKey) {
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(privateKey);
            signature.update(data.getBytes());
            return signature.sign();
        } catch (Exception e) {
            throw new RuntimeException("Failed to sign data", e);
        }
    }


}

