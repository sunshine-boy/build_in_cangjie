// PublicKeyByteArrayHandler.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.PublicKeyByteArrayHandler
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPCompressedData
use bouncycastle::openpgp::PGPEncryptedData
use bouncycastle::openpgp::PGPEncryptedDataGenerator
use bouncycastle::openpgp::PGPEncryptedDataList
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPKeyRingGenerator
use bouncycastle::openpgp::PGPLiteralData
use bouncycastle::openpgp::PGPLiteralDataGenerator
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyEncryptedData
use bouncycastle::openpgp::PGPSecretKey
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::PGPSecretKeyRingCollection
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::jcajce::JcaPGPObjectFactory
use bouncycastle::openpgp::operator::PGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentSignerBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPDigestCalculatorProviderBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPKeyPair
use bouncycastle::openpgp::operator::jcajce::JcePBESecretKeyDecryptorBuilder
use bouncycastle::openpgp::operator::jcajce::JcePBESecretKeyEncryptorBuilder
use bouncycastle::openpgp::operator::jcajce::JcePGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::jcajce::JcePublicKeyDataDecryptorFactoryBuilder
use bouncycastle::openpgp::operator::jcajce::JcePublicKeyKeyEncryptionMethodGenerator
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::security

class PublicKeyByteArrayHandler {

    static public func encrypt(clearData: Array<Int8>, encKey: PGPPublicKey, fileName: String, armor: Bool, withIntegrityCheck: Bool): Array<Int8> {
    if (fileName == null) {
        fileName = PGPLiteralData.CONSOLE
    }
    // Compression could be added here too if required.
    required.        byte[] literalData = createLiteralData(clearData, fileName)
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let out: OutputStream = bOut
    if (armor)        {
            out = new ArmoredOutputStream(out) {
    }
    let encryptorBuilder: PGPDataEncryptorBuilder = new JcePGPDataEncryptorBuilder(PGPEncryptedData.AES_256)            .setProvider("BC")            .setSecureRandom(Random())            .setWithIntegrityPacket(withIntegrityCheck)
    let encGen: PGPEncryptedDataGenerator = PGPEncryptedDataGenerator(encryptorBuilder)
    encGen.addMethod(new JcePublicKeyKeyEncryptionMethodGenerator(encKey).setProvider("BC"))
    let encOut: OutputStream = encGen.open(out, literalData.size)
    encOut.write(literalData)
    encOut.close()
    if (armor)        {
            out.close() {
    }
    return bOut.toByteArray()
    }

    static public func decrypt(encrypted: Array<Int8>, secretKeys: PGPSecretKeyRingCollection, passPhrase: Array<Rune>): Array<Int8> {
    let in: InputStream = PGPUtil.getDecoderStream(new ByteArrayInputStream(encrypted))
    let pgpF: JcaPGPObjectFactory = JcaPGPObjectFactory(in)
    let o: Any = pgpF.nextObject()
    // The first object might be a marker packet.
    (if(r packet.        PGPEncryptedDataList enc =            (o instanceof PGPEncryptedDataList)) { (o as PGPEncryptedDataList) } else { (pgpF.nextObject() as PGPEncryptedDataList) })
    // Find the encrypted-data packet whose key ID we have a matching
    // private key for.
    matchingkey for.        PGPPrivateKey sKey = null
    var pbe: PGPPublicKeyEncryptedData? = null
    var it = enc.getEncryptedDataObjects()
    while (sKey == null && it.hasNext()) {
        it.next()
        let pgpSecKey: PGPSecretKey = secretKeys.getSecretKey(pbe.getKeyID())
        if (pgpSecKey != null)            {
                sKey = pgpSecKey.extractPrivateKey(
                    new JcePBESecretKeyDecryptorBuilder()
                        .setProvider("BC")
                        .build(passPhrase)) {
        }
        )        {
            pbe = (PGPPublicKeyEncryptedData
    }
    if (sKey == null)        {
            throw new IllegalArgumentException("secret key for message not found.") {
    }
    let clear: InputStream = pbe.getDataStream(            new JcePublicKeyDataDecryptorFactoryBuilder().setProvider("BC").build(sKey))
    let plainFact: JcaPGPObjectFactory = JcaPGPObjectFactory(clear)
    let message: Any = plainFact.nextObject()
    // The inner packet sequence is usually CompressedData -> LiteralData,
    // but some producers skip compression.
    eralData,ression.        if (message instanceof PGPCompressedData)        {
            JcaPGPObjectFactory innerFact =
                new JcaPGPObjectFactory(((PGPCompressedData)message).getDataStream());
            message = innerFact.nextObject();
        }
    if (!(message instanceof PGPLiteralData))        {
            throw new PGPException("unexpected packet at top of encrypted message: "
                + message.type.getName()) {
    }
    let plain: Array<Int8> = Streams.readAll(((PGPLiteralData)message).getInputStream())
    if (pbe.isIntegrityProtected() && !pbe.verify())        {
            throw new PGPException("message failed integrity check") {
    }
    return plain
    }

    static public func createLiteralData(clearData: Array<Int8>, fileName: String): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let lData: PGPLiteralDataGenerator = PGPLiteralDataGenerator()
    let pOut: OutputStream = lData.open(bOut, PGPLiteralData.BINARY, fileName,            clearData.size, DateTime.now())
    pOut.write(clearData)
    pOut.close()
    return bOut.toByteArray()
    }

    static public func makeRsaKeyRing(identity: String, passPhrase: Array<Rune>, keySize: Int64): PGPSecretKeyRing {
    let sha1Calc: PGPDigestCalculator = new JcaPGPDigestCalculatorProviderBuilder().build().get(HashAlgorithmTags.SHA1)
    let kpg: KeyPairGenerator = KeyPairGenerator.getInstance("RSA", "BC")
    kpg.initialize(keySize)
    let kp: KeyPair = kpg.generateKeyPair()
    let pgpKey: PGPKeyPair = new JcaPGPKeyPair(PGPPublicKey.RSA_GENERAL, kp, DateTime.now())
    let ringGen: PGPKeyRingGenerator = new PGPKeyRingGenerator(            PGPSignature.POSITIVE_CERTIFICATION,            pgpKey,            identity,            sha1Calc,            null,            null,            new JcaPGPContentSignerBuilder(pgpKey.getPublicKey().getAlgorithm(), HashAlgorithmTags.SHA256)                .setProvider("BC"),            new JcePBESecretKeyEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256, sha1Calc)                .setProvider("BC").build(passPhrase))
    return ringGen.generateSecretKeyRing()
    }

    static public func main(args: Array<String>) {
    // -DM 48 System.out.print
    ut.print        Security.addProvider(new BouncyCastleProvider())
    let passPhrase: Array<Rune> = "demo-passphrase".toCharArray()
    let secretRing: PGPSecretKeyRing = makeRsaKeyRing("Test User <test@example.org>", passPhrase, 2048)
    let secretRings: PGPSecretKeyRingCollection = new PGPSecretKeyRingCollection(            java.util.Collections.singletonList(secretRing))
    // The primary RSA_GENERAL key produced by makeRsaKeyRing is usable
    // for both signing and encryption; pull it out as the recipient key.
    is usableent key.        PGPPublicKey encKey = secretRing.getPublicKey()
    let original: Array<Int8> = "Hello, OpenPGP byte-array encryption!".getBytes("UTF-8")
    let encrypted: Array<Int8> = encrypt(original, encKey, PGPLiteralData.CONSOLE, true, true)
    let roundTrip: Array<Int8> = decrypt(encrypted, secretRings, passPhrase)
    stdout.println("plaintext  : " + String(original, "UTF-8"))
    stdout.println("encrypted (" + encrypted.size + " bytes, armored):")
    stdout.println(String(encrypted, "UTF-8"))
    stdout.println("recovered  : " + String(roundTrip, "UTF-8"))
    if (!Arrays.areEqual(original, roundTrip))        {
            throw new IllegalStateException("byte-array PGP round-trip failed") {
    }
    stdout.println("round-trip OK")
    }

}