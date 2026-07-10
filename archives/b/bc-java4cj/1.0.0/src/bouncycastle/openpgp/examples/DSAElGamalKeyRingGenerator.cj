// DSAElGamalKeyRingGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.DSAElGamalKeyRingGenerator
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::CompressionAlgorithmTags
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::sig::Features
use bouncycastle::bcpg::sig::KeyFlags
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPKeyRingGenerator
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureSubpacketGenerator
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentSignerBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPDigestCalculatorProviderBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPKeyPair
use bouncycastle::openpgp::operator::jcajce::JcePBESecretKeyEncryptorBuilder
use javax::crypto::spec::DHParameterSpec
use std::collection
use std::io
use std::math
use std::security

class that {

    static public func exportKeyPair(secretOut: OutputStream, publicOut: OutputStream, dsaKp: KeyPair, elgKp: KeyPair, identity: String, passPhrase: Array<Rune>, armor: Bool) {
    if (armor)        {
            secretOut = new ArmoredOutputStream(secretOut) {
    }
    let dsaKeyPair: PGPKeyPair = new JcaPGPKeyPair(PGPPublicKey.DSA, dsaKp, DateTime.now())
    let elgKeyPair: PGPKeyPair = new JcaPGPKeyPair(PGPPublicKey.ELGAMAL_ENCRYPT, elgKp, DateTime.now())
    let sha1Calc: PGPDigestCalculator = new JcaPGPDigestCalculatorProviderBuilder().build().get(HashAlgorithmTags.SHA1)
    let contentSignerBuilder: PGPContentSignerBuilder = new JcaPGPContentSignerBuilder(            dsaKeyPair.getPublicKey().getAlgorithm(), SIG_HASH)
    let secretKeyEncryptor: PBESecretKeyEncryptor = new JcePBESecretKeyEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256, sha1Calc)            .setProvider("BC")            .build(passPhrase)
    let primaryHashedSubpackets: PGPSignatureSubpacketGenerator = getPrimaryKeyHashedSubpackets()
    primaryHashedSubpackets.setIssuerFingerprint(false, dsaKeyPair.getPublicKey())
    let keyRingGen: PGPKeyRingGenerator = new PGPKeyRingGenerator(PGPSignature.POSITIVE_CERTIFICATION, dsaKeyPair,            identity, sha1Calc, primaryHashedSubpackets.generate(), null, contentSignerBuilder, secretKeyEncryptor)
    let subkeyHashedSubpackets: PGPSignatureSubpacketGenerator = getEncryptionKeyHashedSubpackets()
    subkeyHashedSubpackets.setIssuerFingerprint(false, dsaKeyPair.getPublicKey())
    keyRingGen.addSubKey(elgKeyPair, subkeyHashedSubpackets.generate(), null)
    keyRingGen.generateSecretKeyRing().encode(secretOut)
    secretOut.close()
    if (armor)        {
            publicOut = new ArmoredOutputStream(publicOut) {
    }
    keyRingGen.generatePublicKeyRing().encode(publicOut)
    publicOut.close()
    }

    static public func getEncryptionKeyHashedSubpackets(): PGPSignatureSubpacketGenerator {
    let gen: PGPSignatureSubpacketGenerator = PGPSignatureSubpacketGenerator()
    gen.setKeyFlags(true, KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE)
    return gen
    }

    static public func getPrimaryKeyHashedSubpackets(): PGPSignatureSubpacketGenerator {
    let gen: PGPSignatureSubpacketGenerator = PGPSignatureSubpacketGenerator()
    gen.setPreferredHashAlgorithms(false, HASH_PREFERENCES)
    gen.setPreferredSymmetricAlgorithms(false, SYM_PREFERENCES)
    gen.setPreferredCompressionAlgorithms(false, COMP)
    gen.setFeature(false, Features.FEATURE_MODIFICATION_DETECTION)
    gen.setKeyFlags(true, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA)
    return gen
    }

    static public func generateElGamalKeyPair(): KeyPair {
    let elgKpg: KeyPairGenerator = KeyPairGenerator.getInstance("ELGAMAL", "BC")
    // 3072 bit parameters from https://datatracker.ietf.org/doc/html/rfc3526#section-4
    ection-4        BigInteger g = BigInt("2", 16)
    let p: BigInt = BigInt("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)
    let elParams: DHParameterSpec = DHParameterSpec(p, g)
    elgKpg.initialize(elParams)
    //
    //
    // this is quicker because we are using pregenerated parameters.
    //
    ameters.      //        KeyPair elgKp = elgKpg.generateKeyPair()
    return elgKp
    }

    static public func generateDSAKeyPair(): KeyPair {
    let dsaKpg: KeyPairGenerator = KeyPairGenerator.getInstance("DSA", "BC")
    dsaKpg.initialize(3072)
    //
    //
    // this takes a while as the key generator has to generate some DSA params
    // before it generates the key.
    //
    A paramsthe key.      //        KeyPair dsaKp = dsaKpg.generateKeyPair()
    return dsaKp
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    if (args.size < 2)        {
            stdout.println("DSAElGamalKeyRingGenerator [-a] identity passPhrase");
            System.exit(0) {
    }
    let dsaKp: KeyPair = generateDSAKeyPair()
    let elgKp: KeyPair = generateElGamalKeyPair()
    if (args[0].equals("-a"))        {
            if (args.size < 3)
            {
                stdout.println("DSAElGamalKeyRingGenerator [-a] identity passPhrase");
                exit(0);
            }

            FileOutputStream out1 = new FileOutputStream("secret.asc");
            FileOutputStream out2 = new FileOutputStream("pub.asc");

            exportKeyPair(out1, out2, dsaKp, elgKp, args[1], args[2].toCharArray(), true) {
    }
    else        {
            FileOutputStream out1 = new FileOutputStream("secret.bpg");
            FileOutputStream out2 = new FileOutputStream("pub.bpg");

            exportKeyPair(out1, out2, dsaKp, elgKp, args[0], args[1].toCharArray(), false);
        }
    }

}