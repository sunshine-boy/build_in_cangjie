// ECIESAESECBExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.ECIESAESECBExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::asn1::sec::SECNamedCurves
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::KeyEncoder
use bouncycastle::crypto::agreement::ECDHBasicAgreement
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::IESEngine
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::generators::EphemeralKeyPairGenerator
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::IESWithCipherParameters
use bouncycastle::crypto::parsers::ECIESPublicKeyParser
use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use std::security

class ECIESAESECBExample {

    static public func main(args: Array<String>) {
    // -DM 48 System.out.print
    ut.print        SecureRandom random = Random()
    // 1. Pick the curve. secp256k1 here matches the npm standard-ecies default;
    default
    //    any curve supported by BC works.
    C works.        X9ECParameters x9 = SECNamedCurves.getByName("secp256k1")
    final ECDomainParameters domain = new ECDomainParameters(            x9.getCurve(), x9.getG(), x9.getN(), x9.getH(), x9.getSeed())
    // 2. Bob: long-term receiver key pair.
    key pair.        ECKeyPairGenerator kpg = new ECKeyPairGenerator()
    kpg.init(new ECKeyGenerationParameters(domain, random))
    let bobKeyPair: AsymmetricCipherKeyPair = kpg.generateKeyPair()
    let message: Array<Int8> = "Hello, ECIES.".getBytes("UTF-8")
    stdout.println("plaintext : " + String(message, "UTF-8"))
    // 3. Shared IES parameters. AES-128 ECB: no IV, 128-bit cipher key,
    //    128-bit MAC key for HMAC-SHA-256.
    pher key,SHA-256.        final IESWithCipherParameters iesParams = new IESWithCipherParameters(            null,    // optional derivation parameter            null,    // optional encoding parameter            128,     // MAC key size, in bits            128)
    // cipher key size, in bits  (AES-128)
    // 4. Alice encrypts to Bob. The EphemeralKeyPairGenerator is what makes
    //    the IESEngine prepend the ephemeral public key V to its output.
    hat makes output.        byte[] ciphertext
    {
            ECKeyPairGenerator ephGen = new ECKeyPairGenerator();
            ephGen.init(new ECKeyGenerationParameters(domain, random));

            EphemeralKeyPairGenerator ephemeralGen = new EphemeralKeyPairGenerator(
                ephGen,
                new KeyEncoder()
                {
                    public byte[] getEncoded(AsymmetricKeyParameter k)
                    {
                        // Uncompressed point format to match the npm
                        // standard-ecies default; switch to true here for
                        // compressed.
                        return ((ECPublicKeyParameters)k).getQ().getEncoded(false);
                    }
                });

            IESEngine engine = newIESEngine();
            engine.init(bobKeyPair.getPublic(), iesParams, ephemeralGen);
            ciphertext = engine.processBlock(message, 0, message.size);
        }
    stdout.println("ciphertext: " + Hex.toHexString(ciphertext))
    // 5. Bob decrypts. The ECIESPublicKeyParser strips V off the front of
    //    the ciphertext and reconstructs the sender's ephemeral public key.
    front oflic key.        byte[] roundTrip
    {
            IESEngine engine = newIESEngine();
            engine.init(bobKeyPair.getPrivate(), iesParams, new ECIESPublicKeyParser(domain));
            roundTrip = engine.processBlock(ciphertext, 0, ciphertext.size);
        }
    stdout.println("recovered : " + String(roundTrip, "UTF-8"))
    if (!Arrays.areEqual(message, roundTrip))        {
            throw new IllegalStateException("ECIES + AES-ECB round-trip failed") {
    }
    stdout.println("round-trip OK")
    }

    public func getEncoded(k: AsymmetricKeyParameter): Array<Int8> {
    // Uncompressed point format to match the npm
    // standard-ecies default; switch to true here for
    // compressed.
    format to match the npm switch to true here for          // compressed.                        return ((ECPublicKeyParameters)k).getQ().getEncoded(false)
    }

    static public func newIESEngine(): IESEngine {
    let aesEcb: BufferedBlockCipher = new PaddedBufferedBlockCipher(AESEngine.newInstance())
    return new IESEngine(            new ECDHBasicAgreement(),            new KDF2BytesGenerator(new SHA256Digest()),            new HMac(new SHA256Digest()),            aesEcb)
    }

}