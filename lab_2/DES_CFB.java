import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESKeySpec;
import java.security.SecureRandom;
import java.util.Scanner;

/**
 * Реалізація алгоритму DES у режимі CFB (Cipher Feedback).
 *
 * Режим CFB реалізовано вручну на основі DES у режимі ECB,
 * який використовується лише як блочний примітив (E_K).
 *
 * Схема CFB (розмір блоку = 8 байт):
 *   Шифрування: C_i = P_i XOR E_K(C_{i-1}),  C_0 = IV
 *   Дешифрування: P_i = C_i XOR E_K(C_{i-1}), C_0 = IV
 */
public class DES_CFB {

    private static final int BLOCK_SIZE = 8; // DES працює з блоками по 8 байт

    // Генерація випадкового 8-байтового ключа DES
    public static byte[] generateKey() throws Exception {
        byte[] key = new byte[BLOCK_SIZE];
        SecureRandom random = new SecureRandom();
        random.nextBytes(key);
        // Виправлення бітів парності (DES використовує 56 значущих біт + 8 біт парності)
        DESKeySpec keySpec = new DESKeySpec(key);
        return keySpec.getKey();
    }

    // Генерація випадкового вектора ініціалізації (IV)
    public static byte[] generateIV() {
        byte[] iv = new byte[BLOCK_SIZE];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    // Шифрування одного блоку через DES/ECB (використовується як примітив E_K)
    private static byte[] desEncryptBlock(byte[] block, byte[] keyBytes) throws Exception {
        DESKeySpec keySpec = new DESKeySpec(keyBytes);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("DES");
        SecretKey key = factory.generateSecret(keySpec);

        Cipher cipher = Cipher.getInstance("DES/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(block);
    }

    // XOR двох масивів байт довжиною len
    private static byte[] xor(byte[] a, byte[] b, int len) {
        byte[] result = new byte[len];
        for (int i = 0; i < len; i++) {
            result[i] = (byte) (a[i] ^ b[i]);
        }
        return result;
    }

    // Шифрування у режимі CFB
    public static byte[] encryptCFB(byte[] plaintext, byte[] key, byte[] iv) throws Exception {
        byte[] ciphertext = new byte[plaintext.length];
        byte[] feedback = iv.clone(); // C_0 = IV

        int offset = 0;
        while (offset < plaintext.length) {
            // E_K(feedback)
            byte[] encryptedFeedback = desEncryptBlock(feedback, key);

            // Скільки байт обробити в поточному блоці
            int blockLen = Math.min(BLOCK_SIZE, plaintext.length - offset);

            // C_i = P_i XOR E_K(C_{i-1})
            byte[] plainBlock = new byte[blockLen];
            System.arraycopy(plaintext, offset, plainBlock, 0, blockLen);
            byte[] cipherBlock = xor(plainBlock, encryptedFeedback, blockLen);

            System.arraycopy(cipherBlock, 0, ciphertext, offset, blockLen);

            // Оновлюємо feedback: для повного блоку — цілий C_i;
            // для останнього неповного — доповнюємо нулями (далі не використовуватиметься)
            if (blockLen == BLOCK_SIZE) {
                feedback = cipherBlock;
            }

            offset += blockLen;
        }

        return ciphertext;
    }

    // Дешифрування у режимі CFB (використовується ТА САМА операція E_K, а не D_K!)
    public static byte[] decryptCFB(byte[] ciphertext, byte[] key, byte[] iv) throws Exception {
        byte[] plaintext = new byte[ciphertext.length];
        byte[] feedback = iv.clone();

        int offset = 0;
        while (offset < ciphertext.length) {
            byte[] encryptedFeedback = desEncryptBlock(feedback, key);

            int blockLen = Math.min(BLOCK_SIZE, ciphertext.length - offset);

            byte[] cipherBlock = new byte[blockLen];
            System.arraycopy(ciphertext, offset, cipherBlock, 0, blockLen);

            // P_i = C_i XOR E_K(C_{i-1})
            byte[] plainBlock = xor(cipherBlock, encryptedFeedback, blockLen);
            System.arraycopy(plainBlock, 0, plaintext, offset, blockLen);

            if (blockLen == BLOCK_SIZE) {
                feedback = cipherBlock;
            }

            offset += blockLen;
        }

        return plaintext;
    }

    // Перетворення масиву байт у hex-рядок для зручного виводу
    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    // Зворотне перетворення: hex-рядок -> масив байт
    public static byte[] hexToBytes(String hex) {
        hex = hex.replaceAll("\\s+", "");
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                                + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    public static void main(String[] args) throws Exception {
        Scanner scanner = new Scanner(System.in);

        System.out.println("=== DES у режимі CFB ===");
        System.out.print("Введіть повідомлення для шифрування: ");
        String text = scanner.nextLine();

        byte[] plaintext = text.getBytes("UTF-8");

        // Генеруємо ключ та IV
        byte[] key = generateKey();
        byte[] iv = generateIV();

        System.out.println("\nЗгенерований ключ (hex): " + bytesToHex(key));
        System.out.println("Вектор ініціалізації IV (hex): " + bytesToHex(iv));
        System.out.println("Відкритий текст: " + text);
        System.out.println("Відкритий текст (hex): " + bytesToHex(plaintext));

        // Шифрування
        byte[] ciphertext = encryptCFB(plaintext, key, iv);
        System.out.println("\nЗашифрований текст (hex): " + bytesToHex(ciphertext));

        // Дешифрування
        byte[] decrypted = decryptCFB(ciphertext, key, iv);
        String decryptedText = new String(decrypted, "UTF-8");

        System.out.println("\nРозшифрований текст (hex): " + bytesToHex(decrypted));
        System.out.println("Розшифрований текст: " + decryptedText);

        // Перевірка
        if (text.equals(decryptedText)) {
            System.out.println("\n[OK] Відкритий і розшифрований тексти збігаються.");
        } else {
            System.out.println("\n[ПОМИЛКА] Тексти не збігаються!");
        }

        scanner.close();
    }
}
