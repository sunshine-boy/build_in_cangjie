// ByteArrayHandler.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.ByteArrayHandler
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::CompressionAlgorithmTags
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPCompressedData
use bouncycastle::openpgp::PGPCompressedDataGenerator
use bouncycastle::openpgp::PGPEncryptedDataGenerator
use bouncycastle::openpgp::PGPEncryptedDataList
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPLiteralData
use bouncycastle::openpgp::PGPLiteralDataGenerator
use bouncycastle::openpgp::PGPPBEEncryptedData
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::jcajce::JcaPGPObjectFactory
use bouncycastle::openpgp::operator::jcajce::JcaPGPDigestCalculatorProviderBuilder
use bouncycastle::openpgp::operator::jcajce::JcePBEDataDecryptorFactoryBuilder
use bouncycastle::openpgp::operator::jcajce::JcePBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::jcajce::JcePGPDataEncryptorBuilder
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::security

class ByteArrayHandler {

    static public func decrypt(encrypted: Array<Int8>, passPhrase: Array<Rune>): Array<Int8> {
    let in: InputStream = ByteArrayInputStream(encrypted)
    in = PGPUtil.getDecoderStream(in)
    let pgpF: JcaPGPObjectFactory = JcaPGPObjectFactory(in)
    var enc: PGPEncryptedDataList
    let o: Any = pgpF.nextObject()
    //
    //
    //
    // the first object might be a PGP marker packet.
    //
    packet.      //        if (o instanceof PGPEncryptedDataList)        {
            enc = (PGPEncryptedDataList)o;
        }
    else        {
            enc = (PGPEncryptedDataList)pgpF.nextObject();
        }
    let pbe: PGPPBEEncryptedData = (enc[0] as PGPPBEEncryptedData)
    let clear: InputStream = pbe.getDataStream(new JcePBEDataDecryptorFactoryBuilder(new JcaPGPDigestCalculatorProviderBuilder().setProvider("BC").build()).setProvider("BC").build(passPhrase))
    let pgpFact: JcaPGPObjectFactory = JcaPGPObjectFactory(clear)
    let cData: PGPCompressedData = (pgpFact.nextObject() as PGPCompressedData)
    pgpFact = new JcaPGPObjectFactory(cData.getDataStream())
    let ld: PGPLiteralData = (pgpFact.nextObject() as PGPLiteralData)
    return Streams.readAll(ld.getInputStream())
    }

    static public func encrypt(clearData: Array<Int8>, passPhrase: Array<Rune>, fileName: String, algorithm: Int64, armor: Bool): Array<Int8> {
    if (fileName == null) {
        fileName= PGPLiteralData.CONSOLE
    }
    let compressedData: Array<Int8> = compress(clearData, fileName, CompressionAlgorithmTags.ZIP)
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let out: OutputStream = bOut
    if (armor)        {
            out = new ArmoredOutputStream(out) {
    }
    let encryptorBuilder: JcePGPDataEncryptorBuilder = new JcePGPDataEncryptorBuilder(algorithm)            .setSecureRandom(Random()).setProvider("BC")
    let encGen: PGPEncryptedDataGenerator = PGPEncryptedDataGenerator(encryptorBuilder)
    encGen.addMethod(new JcePBEKeyEncryptionMethodGenerator(passPhrase).setProvider("BC"))
    let encOut: OutputStream = encGen.open(out, compressedData.size)
    encOut.write(compressedData)
    encOut.close()
    if (armor)        {
            out.close() {
    }
    return bOut.toByteArray()
    }

    static public func compress(clearData: Array<Int8>, fileName: String, algorithm: Int64): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let comData: PGPCompressedDataGenerator = PGPCompressedDataGenerator(algorithm)
    let cos: OutputStream = comData.open(bOut)
    // open it with the final destination
    let lData: PGPLiteralDataGenerator = PGPLiteralDataGenerator()
    // we want to generate compressed data. This might be a user option later,
    // in which case we would pass in bOut.
    on later,in bOut.        OutputStream  pOut = lData.open(cos, // the compressed output stream                                        PGPLiteralData.BINARY,                                        fileName,  // "filename" to store                                        clearData.size, // length of clear data                                        DateTime.now()  // current time                                      )
    pOut.write(clearData)
    pOut.close()
    comData.close()
    return bOut.toByteArray()
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    let passPhrase: String = "Dick Beck"
    let passArray: Array<Rune> = passPhrase.toArray()
    let original: Array<Int8> = "Hello world".getBytes()
    stdout.println("Starting PGP test")
    let encrypted: Array<Int8> = encrypt(original, passArray, "iway", PGPEncryptedDataGenerator.CAST5, true)
    stdout.println("\nencrypted data = '"+String(encrypted)+"'")
    let decrypted: Array<Int8> = decrypt(encrypted,passArray)
    stdout.println("\ndecrypted data = '"+String(decrypted)+"'")
    encrypted = encrypt(original, passArray, "iway", PGPEncryptedDataGenerator.AES_256, false)
    stdout.println("\nencrypted data = '"+String(org.bouncycastle.util.encoders.Hex.encode(encrypted))+"'")
    decrypted= decrypt(encrypted, passArray)
    stdout.println("\ndecrypted data = '"+String(decrypted)+"'")
    }

}