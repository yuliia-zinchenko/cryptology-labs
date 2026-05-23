import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Scanner;

public class ElGamal {

    private static final SecureRandom random = new SecureRandom();

    // Швидке піднесення до степеня за модулем: (base^exp) mod m
    public static BigInteger modPow(BigInteger base, BigInteger exp, BigInteger m) {
        return base.modPow(exp, m);
    }

    // Генерація великого простого числа p заданої бітової довжини
    public static BigInteger generatePrime(int bitLength) {
        return BigInteger.probablePrime(bitLength, random);
    }

    // Пошук первісного кореня (генератора) за модулем p
    public static BigInteger findGenerator(BigInteger p) {
        BigInteger pMinus1 = p.subtract(BigInteger.ONE);
        // Для простоти беремо випадкове g та перевіряємо
        while (true) {
            BigInteger g = new BigInteger(p.bitLength() - 1, random);
            if (g.compareTo(BigInteger.TWO) < 0) continue;
            // Перевірка: g^((p-1)/2) mod p != 1 — простий тест
            if (g.modPow(pMinus1.divide(BigInteger.TWO), p).equals(pMinus1)) {
                return g;
            }
        }
    }

    // Клас для зберігання відкритого ключа
    public static class PublicKey {
        public final BigInteger p, g, y;
        public PublicKey(BigInteger p, BigInteger g, BigInteger y) {
            this.p = p; this.g = g; this.y = y;
        }
    }

    // Клас для зберігання пари (зашифроване повідомлення)
    public static class Cipher {
        public final BigInteger a, b;
        public Cipher(BigInteger a, BigInteger b) {
            this.a = a; this.b = b;
        }
    }

    // Генерація ключів
    public static BigInteger[] generateKeys(int bitLength) {
        BigInteger p = generatePrime(bitLength);
        BigInteger g = findGenerator(p);
        // Закритий ключ x: 1 < x < p-1
        BigInteger x;
        do {
            x = new BigInteger(p.bitLength() - 1, random);
        } while (x.compareTo(BigInteger.ONE) <= 0 || x.compareTo(p.subtract(BigInteger.ONE)) >= 0);
        // Відкритий ключ y = g^x mod p
        BigInteger y = g.modPow(x, p);
        return new BigInteger[]{p, g, y, x};
    }

    // Шифрування повідомлення m відкритим ключем
    public static Cipher encrypt(BigInteger m, PublicKey pub) {
        BigInteger pMinus1 = pub.p.subtract(BigInteger.ONE);
        BigInteger k;
        // k — випадкове, взаємно просте з p-1
        do {
            k = new BigInteger(pub.p.bitLength() - 1, random);
        } while (k.compareTo(BigInteger.ONE) <= 0
                || k.compareTo(pMinus1) >= 0
                || !k.gcd(pMinus1).equals(BigInteger.ONE));

        BigInteger a = pub.g.modPow(k, pub.p);
        BigInteger b = m.multiply(pub.y.modPow(k, pub.p)).mod(pub.p);
        return new Cipher(a, b);
    }

    // Дешифрування за закритим ключем x
    public static BigInteger decrypt(Cipher c, BigInteger x, BigInteger p) {
        // m = b * (a^x)^(-1) mod p
        BigInteger aPowX = c.a.modPow(x, p);
        BigInteger aPowXInv = aPowX.modInverse(p);
        return c.b.multiply(aPowXInv).mod(p);
    }

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        System.out.println("=== Алгоритм Ель-Гамаля ===");
        System.out.print("Введіть бітову довжину простого числа p (наприклад, 256): ");
        int bitLength = scanner.nextInt();
        scanner.nextLine();

        System.out.println("\nГенерація ключів...");
        BigInteger[] keys = generateKeys(bitLength);
        BigInteger p = keys[0], g = keys[1], y = keys[2], x = keys[3];

        System.out.println("Відкритий ключ:");
        System.out.println("  p = " + p);
        System.out.println("  g = " + g);
        System.out.println("  y = " + y);
        System.out.println("Закритий ключ:");
        System.out.println("  x = " + x);

        System.out.print("\nВведіть повідомлення (текст): ");
        String text = scanner.nextLine();

        // Перетворюємо текст у BigInteger
        BigInteger m = new BigInteger(1, text.getBytes());
        if (m.compareTo(p) >= 0) {
            System.out.println("Помилка: повідомлення завелике для обраного p. Збільшіть бітову довжину.");
            return;
        }

        System.out.println("\nПовідомлення у вигляді числа: " + m);

        PublicKey pub = new PublicKey(p, g, y);
        Cipher c = encrypt(m, pub);

        System.out.println("\nЗашифроване повідомлення:");
        System.out.println("  a = " + c.a);
        System.out.println("  b = " + c.b);

        BigInteger decrypted = decrypt(c, x, p);
        System.out.println("\nРозшифроване число: " + decrypted);

        String decryptedText = new String(decrypted.toByteArray());
        System.out.println("Розшифрований текст: " + decryptedText);

        scanner.close();
    }
}
