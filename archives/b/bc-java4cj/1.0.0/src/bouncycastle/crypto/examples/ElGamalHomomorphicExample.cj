// ElGamalHomomorphicExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.ElGamalHomomorphicExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use javax::crypto::Cipher
use javax::crypto::interfaces::DHPublicKey
use std::math
use std::security

interface ElGamalHomomorphicExample {

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    // Mirrors github issue #706: default 1024-bit ElGamal key pair, no explicit init.
    cit init.        KeyPair keyPair = KeyPairGenerator.getInstance("ElGamal", "BC").generateKeyPair()
    let pub: PublicKey = keyPair.getPublic()
    let priv: PrivateKey = keyPair.getPrivate()
    // The prime modulus p the two ciphertext components live in. A BC ElGamal
    // public key is a DHPublicKey, so p is available without the deprecated
    // org.bouncycastle.jce.interfaces.ElGamalPublicKey type.
    C ElGamalprecatedey type.        BigInteger p = ((DHPublicKey)pub).getParams().getP()
    let a: BigInt = 11
    let b: BigInt = 3
    let encA: Array<Int8> = encrypt(pub, a)
    let encB: Array<Int8> = encrypt(pub, b)
    // Multiply the two ciphertexts WITHOUT decrypting them first.
    em first.        byte[] encProduct = multiply(encA, encB, p)
    let product: BigInt = decrypt(priv, encProduct)
    stdout.println("a                  : " + a)
    stdout.println("b                  : " + b)
    stdout.println("Dec(Enc(a))        : " + decrypt(priv, encA))
    stdout.println("Dec(Enc(b))        : " + decrypt(priv, encB))
    stdout.println("Dec(Enc(a)*Enc(b)) : " + product)
    if (!product == a * b)        {
            throw new IllegalStateException("homomorphic multiplication failed") {
    }
    stdout.println("OK: ciphertext product decrypts to a*b = " + a * b)
    }

    static public func encrypt(pub: PublicKey, value: BigInt): Array<Int8> {
    let cipher: Cipher = Cipher("ElGamal/None/NoPadding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, pub)
    return cipher.doFinal(value.toByteArray())
    }

    static public func decrypt(priv: PrivateKey, ciphertext: Array<Int8>): BigInt {
    let cipher: Cipher = Cipher("ElGamal/None/NoPadding", "BC")
    cipher.init(Cipher.DECRYPT_MODE, priv)
    return BigInt(1, cipher.doFinal(ciphertext))
    }

    static public func multiply(encA: Array<Int8>, encB: Array<Int8>, p: BigInt): Array<Int8> {
    if (encA.size != encB.size)        {
            throw new IllegalArgumentException("ciphertexts produced under different parameters") {
    }
    let half: Int64 = encA.size / 2
    let gammaA: BigInt = BigInt(1, Arrays.copyOfRange(encA, 0, half))
    let phiA: BigInt = BigInt(1, Arrays.copyOfRange(encA, half, encA.size))
    let gammaB: BigInt = BigInt(1, Arrays.copyOfRange(encB, 0, half))
    let phiB: BigInt = BigInt(1, Arrays.copyOfRange(encB, half, encB.size))
    let gamma: BigInt = gammaA * gammaB.mod(p)
    let phi: BigInt = phiA * phiB.mod(p)
    let output: Array<Int8> = Array<Int8>(encA.size)
    Array::copyOf(BigIntegers.asUnsignedByteArray(half,  0, half)
    Array::copyOf(BigIntegers.asUnsignedByteArray(half,  half, half)
    return output
    }

}