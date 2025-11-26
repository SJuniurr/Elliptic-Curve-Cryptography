using System;
using System.Security.Cryptography;
using System.Text;

namespace ECC
{
    public class ECCEncryption
    {
        // -------------------------------
        // Criptografia (ECIES)
        // -------------------------------
        public static (byte[] ciphertext, byte[] publicKey) Encrypt(byte[] data, ECDiffieHellmanPublicKey receiverPublicKey)
        {
            using var senderEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

            // 1. Gerar a chave pública efêmera
            byte[] senderPublicKey = senderEcdh.ExportSubjectPublicKeyInfo();

            // 2. Gerar chave simétrica compartilhada (ECDH)
            byte[] sharedKey = senderEcdh.DeriveKeyMaterial(receiverPublicKey);

            // 3. Usar AES para criptografar os dados
            using var aes = Aes.Create();
            aes.Key = sharedKey;
            aes.GenerateIV();

            using var encryptor = aes.CreateEncryptor();
            byte[] cipherText = encryptor.TransformFinalBlock(data, 0, data.Length);

            // Retornar:
            // - ciphertext  
            // - chave pública efêmera (necessária para decriptar)
            byte[] result = new byte[aes.IV.Length + cipherText.Length];
            Buffer.BlockCopy(aes.IV, 0, result, 0, aes.IV.Length);
            Buffer.BlockCopy(cipherText, 0, result, aes.IV.Length, cipherText.Length);

            return (result, senderPublicKey);
        }

        // -------------------------------
        // Descriptografia
        // -------------------------------
        public static byte[] Decrypt(byte[] encryptedData, byte[] senderPublicKey, ECDiffieHellman receiver)
        {
            using var senderPubKeyObj = ECDiffieHellman.Create();
            senderPubKeyObj.ImportSubjectPublicKeyInfo(senderPublicKey, out _);

            // 1. Derivar mesma chave simétrica
            byte[] sharedKey = receiver.DeriveKeyMaterial(senderPubKeyObj.PublicKey);

            // 2. Extrair IV e ciphertext
            using var aes = Aes.Create();
            aes.Key = sharedKey;

            byte[] iv = new byte[aes.BlockSize / 8];
            byte[] cipherText = new byte[encryptedData.Length - iv.Length];

            Buffer.BlockCopy(encryptedData, 0, iv, 0, iv.Length);
            Buffer.BlockCopy(encryptedData, iv.Length, cipherText, 0, cipherText.Length);

            aes.IV = iv;

            using var decryptor = aes.CreateDecryptor();
            return decryptor.TransformFinalBlock(cipherText, 0, cipherText.Length);
        }
    }

    class Program
    {
        static void Main(string[] args)
        {
            // Gerar par de chaves ECC do receptor
            using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

            // -----------------------------
            // MOSTRAR CHAVE PRIVADA E PÚBLICA
            // -----------------------------
            byte[] privateKey = receiver.ExportECPrivateKey();
            byte[] publicKey = receiver.ExportSubjectPublicKeyInfo();

            Console.WriteLine("=== CHAVES DO RECEPTOR ===");
            Console.WriteLine("Chave Privada (Base64):");
            Console.WriteLine(Convert.ToBase64String(privateKey));
            Console.WriteLine();

            Console.WriteLine("Chave Pública (Base64):");
            Console.WriteLine(Convert.ToBase64String(publicKey));
            Console.WriteLine();
            // -----------------------------

            string originalMessage = "Antedeguemon";
            byte[] data = Encoding.UTF8.GetBytes(originalMessage);

            // --- CRIPTOGRAFAR ---
            var (ciphertext, ephemeralPublic) = ECCEncryption.Encrypt(data, receiver.PublicKey);

            // --- DESCRIPTOGRAFAR ---
            byte[] plaintext = ECCEncryption.Decrypt(ciphertext, ephemeralPublic, receiver);

            Console.WriteLine("Mensagem Original: " + originalMessage);
            Console.WriteLine("Mensagem criptografada (Base64): " + Convert.ToBase64String(ciphertext));
            Console.WriteLine("Mensagem decriptada: " + Encoding.UTF8.GetString(plaintext));
        }
    }
}
