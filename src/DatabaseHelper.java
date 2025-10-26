
import java.sql.*;
import java.util.Base64;

public class DatabaseHelper {
    private static final String DB_URL = "jdbc:sqlite:parking_system.db";

    public static void initializeDatabase() {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             Statement stmt = conn.createStatement()) {

            String createAccountsTable = "CREATE TABLE IF NOT EXISTS accounts (" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    "fullName TEXT, " +
                    "userType TEXT, " +
                    "phoneNumber TEXT UNIQUE NOT NULL, " +
                    "carPlate TEXT UNIQUE NOT NULL, " +
                    "password TEXT, " +
                    "certificate BLOB)";
            stmt.execute(createAccountsTable);

            String createReservationsTable = "CREATE TABLE IF NOT EXISTS reservations (" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    "spotNumber TEXT NOT NULL, " +
                    "reservationDate TEXT NOT NULL, " +
                    "reservationTime TEXT NOT NULL)";
            stmt.execute(createReservationsTable);
            System.out.println("Reservations table created or verified.");

            String createActivityLogTable = "CREATE TABLE IF NOT EXISTS activity_log (" +
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    "operation TEXT NOT NULL, " +
                    "data TEXT NOT NULL, " +
                    "signature BLOB NOT NULL, " +
                    "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)";
            stmt.execute(createActivityLogTable);

        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    public static boolean createAccount(String fullName, String userType, String phoneNumber, String carPlate, String password) {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             PreparedStatement pstmt = conn.prepareStatement(
                     "INSERT INTO accounts (fullName, userType, phoneNumber, carPlate, password) VALUES (?, ?, ?, ?, ?)")) {

            String hashedPassword = SecurityHelper.hashPassword(password); // تشفير كلمة المرور
            pstmt.setString(1, fullName);
            pstmt.setString(2, userType);
            pstmt.setString(3, phoneNumber);
            pstmt.setString(4, carPlate);
            pstmt.setString(5, hashedPassword); // تخزين كلمة المرور المُشفّرة

            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            e.printStackTrace();
            return false;
        }
    }

    public static boolean authenticateUser(String fullName, String password) {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             PreparedStatement pstmt = conn.prepareStatement(
                     "SELECT password FROM accounts WHERE fullName = ?")) {

            pstmt.setString(1, fullName);
            ResultSet rs = pstmt.executeQuery();

            if (rs.next()) {
                String storedPasswordHash = rs.getString("password");
                String enteredPasswordHash = SecurityHelper.hashPassword(password); // تشفير كلمة المرور المُدخلة
                return storedPasswordHash.equals(enteredPasswordHash); // مقارنة كلمات المرور المُشفّرة
            }
            return false;
        } catch (SQLException e) {
            e.printStackTrace();
            return false;
        }
    }

    public static boolean reserveSpot(String spotNumber, String reservationDate, String reservationTime) {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             PreparedStatement pstmt = conn.prepareStatement("INSERT INTO reservations (spotNumber, reservationDate, reservationTime) VALUES (?, ?, ?)")) {

            pstmt.setString(1, spotNumber);
            pstmt.setString(2, reservationDate);
            pstmt.setString(3, reservationTime);

            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            e.printStackTrace();
            return false;
        }
    }

    public static void logActivity(String operation, String data, byte[] signature) {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             PreparedStatement stmt = conn.prepareStatement("INSERT INTO activity_log (operation, data, signature) VALUES (?, ?, ?)")) {
            stmt.setString(1, operation);
            stmt.setString(2, data);
            stmt.setBytes(3, signature);
            stmt.executeUpdate();
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    public static boolean storeCertificate(String fullName, byte[] certificateBytes) {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             PreparedStatement pstmt = conn.prepareStatement(
                     "UPDATE accounts SET certificate = ? WHERE fullName = ?")) {

            pstmt.setBytes(1, certificateBytes);
            pstmt.setString(2, fullName);
            return pstmt.executeUpdate() > 0;
        } catch (SQLException e) {
            e.printStackTrace();
            return false;
        }
    }

//    public static byte[] getCertificate(String fullName) {
//        try (Connection conn = DriverManager.getConnection(DB_URL);
//             PreparedStatement pstmt = conn.prepareStatement(
//                     "SELECT certificate FROM accounts WHERE fullName = ?")) {
//
//            pstmt.setString(1, fullName);
//            ResultSet rs = pstmt.executeQuery();
//            if (rs.next()) {
//                return rs.getBytes("certificate");
//            }
//        } catch (SQLException e) {
//            e.printStackTrace();
//        }
//        return null;
//    }

    public static void printAccounts() {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT * FROM accounts")) {

            while (rs.next()) {
                System.out.println("ID: " + rs.getInt("id"));
                System.out.println("Full Name: " + rs.getString("fullName"));
                System.out.println("User Type: " + rs.getString("userType"));
                System.out.println("Phone Number: " + rs.getString("phoneNumber"));
                System.out.println("Car Plate: " + rs.getString("carPlate"));
                System.out.println("Password (hashed): " + rs.getString("password")); // مشفرة
                System.out.println("Certificate: " + rs.getBytes("certificate") ); // مشفرة
                System.out.println("---------------------------------------");
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    public static void printReservations() {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT * FROM reservations")) {

            while (rs.next()) {
                System.out.println("ID: " + rs.getInt("id"));
                System.out.println("Spot Number: " + rs.getString("spotNumber"));
                System.out.println("Reservation Date: " + rs.getString("reservationDate"));
                System.out.println("Reservation Time: " + rs.getString("reservationTime"));
                System.out.println("---------------------------------------");
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }

    public static void printActivityLog() {
        try (Connection conn = DriverManager.getConnection(DB_URL);
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT * FROM activity_log")) {

            while (rs.next()) {
                System.out.println("ID: " + rs.getInt("id"));
                System.out.println("Operation: " + rs.getString("operation"));
                System.out.println("Data: " + rs.getString("data"));
                System.out.println("Signature: " + Base64.getEncoder().encodeToString(rs.getBytes("signature"))); // مشفرة
                System.out.println("Timestamp: " + rs.getString("timestamp"));
                System.out.println("---------------------------------------");
            }
        } catch (SQLException e) {
            e.printStackTrace();
        }
    }


}
