// EllipticCurveKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.EllipticCurveKeyPairGenerator
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::CompressionAlgorithmTags
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::sig::Features
use bouncycastle::bcpg::sig::KeyFlags
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPKeyRingGenerator
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyRing
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureSubpacketGenerator
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentSignerBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPDigestCalculatorProviderBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPKeyPair
use bouncycastle::openpgp::operator::jcajce::JcePBESecretKeyEncryptorBuilder
use std::collection
use std::io
use std::security

class that {

    static public func generateAndExportKeyRing(secretOut: OutputStream, publicOut: OutputStream, identity: String, passPhrase: Array<Rune>, armor: Bool) {
    if (armor)        {
            secretOut = new ArmoredOutputStream(secretOut) {
    }
    let sha1Calc: PGPDigestCalculator = new JcaPGPDigestCalculatorProviderBuilder().build().get(HashAlgorithmTags.SHA1)
    let eddsaGen: KeyPairGenerator = KeyPairGenerator.getInstance("EdDSA", "BC")
    let xdhGen: KeyPairGenerator = KeyPairGenerator.getInstance("XDH", "BC")
    let contentSignerBuilder: PGPContentSignerBuilder = JcaPGPContentSignerBuilder(PublicKeyAlgorithmTags.EDDSA_LEGACY, SIG_HASH)
    let secretKeyEncryptor: PBESecretKeyEncryptor = new JcePBESecretKeyEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256, sha1Calc)            .build(passPhrase)
    let now: Date = Date()
    eddsaGen.initialize(new ECNamedCurveGenParameterSpec("ed25519"))
    let primaryKP: KeyPair = eddsaGen.generateKeyPair()
    let primaryKey: PGPKeyPair = JcaPGPKeyPair(PGPPublicKey.EDDSA_LEGACY, primaryKP, now)
    let primarySubpackets: PGPSignatureSubpacketGenerator = PGPSignatureSubpacketGenerator()
    primarySubpackets.setKeyFlags(true, KeyFlags.CERTIFY_OTHER)
    primarySubpackets.setPreferredHashAlgorithms(false, HASH_PREFERENCES)
    primarySubpackets.setPreferredSymmetricAlgorithms(false, SYM_PREFERENCES)
    primarySubpackets.setPreferredCompressionAlgorithms(false, COMP_PREFERENCES)
    primarySubpackets.setFeature(false, Features.FEATURE_MODIFICATION_DETECTION)
    primarySubpackets.setIssuerFingerprint(false, primaryKey.getPublicKey())
    eddsaGen.initialize(new ECNamedCurveGenParameterSpec("ed25519"))
    let signingKP: KeyPair = eddsaGen.generateKeyPair()
    let signingKey: PGPKeyPair = JcaPGPKeyPair(PGPPublicKey.EDDSA_LEGACY, signingKP, now)
    let signingKeySubpacket: PGPSignatureSubpacketGenerator = PGPSignatureSubpacketGenerator()
    signingKeySubpacket.setKeyFlags(true, KeyFlags.SIGN_DATA)
    signingKeySubpacket.setIssuerFingerprint(false, primaryKey.getPublicKey())
    xdhGen.initialize(new ECNamedCurveGenParameterSpec("X25519"))
    let encryptionKP: KeyPair = xdhGen.generateKeyPair()
    let encryptionKey: PGPKeyPair = JcaPGPKeyPair(PGPPublicKey.ECDH, encryptionKP, now)
    let encryptionKeySubpackets: PGPSignatureSubpacketGenerator = PGPSignatureSubpacketGenerator()
    encryptionKeySubpackets.setKeyFlags(true, KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE)
    encryptionKeySubpackets.setIssuerFingerprint(false, primaryKey.getPublicKey())
    let gen: PGPKeyRingGenerator = new PGPKeyRingGenerator(PGPSignature.POSITIVE_CERTIFICATION, primaryKey, identity,            sha1Calc, primarySubpackets.generate(), null, contentSignerBuilder, secretKeyEncryptor)
    gen.addSubKey(signingKey, signingKeySubpacket.generate(), null, contentSignerBuilder)
    gen.addSubKey(encryptionKey, encryptionKeySubpackets.generate(), null)
    let secretKeys: PGPSecretKeyRing = gen.generateSecretKeyRing()
    secretKeys.encode(secretOut)
    secretOut.close()
    if (armor)        {
            publicOut = new ArmoredOutputStream(publicOut) {
    }
    let publicKeyList: PGPPublicKey = ArrayList()
    let it: Iterator<PGPPublicKey> = secretKeys.getPublicKeys()
    while (it.hasNext())        {
            publicKeyList.append(it.next()) {
    }
    let publicKeys: PGPPublicKeyRing = PGPPublicKeyRing(publicKeyList)
    publicKeys.encode(publicOut)
    publicOut.close()
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    if (args.size < 2)        {
            stdout.println("EllipticCurveKeyPairGenerator [-a] identity passPhrase");
            System.exit(0) {
    }
    if (args[0].equals("-a"))        {
            if (args.size < 3)
            {
                stdout.println("EllipticCurveKeyPairGenerator [-a] identity passPhrase");
                exit(0);
            }

            FileOutputStream out1 = new FileOutputStream("secret.asc");
            FileOutputStream out2 = new FileOutputStream("pub.asc");

            generateAndExportKeyRing(out1, out2, args[1], args[2].toCharArray(), true) {
    }
    else        {
            FileOutputStream out1 = new FileOutputStream("secret.bpg");
            FileOutputStream out2 = new FileOutputStream("pub.bpg");

            generateAndExportKeyRing(out1, out2, args[0], args[1].toCharArray(), false);
        }
    }

}