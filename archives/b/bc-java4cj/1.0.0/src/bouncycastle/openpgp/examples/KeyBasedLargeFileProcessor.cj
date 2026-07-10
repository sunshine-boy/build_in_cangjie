// KeyBasedLargeFileProcessor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.KeyBasedLargeFileProcessor
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPCompressedData
use bouncycastle::openpgp::PGPCompressedDataGenerator
use bouncycastle::openpgp::PGPEncryptedData
use bouncycastle::openpgp::PGPEncryptedDataGenerator
use bouncycastle::openpgp::PGPEncryptedDataList
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPLiteralData
use bouncycastle::openpgp::PGPOnePassSignatureList
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyEncryptedData
use bouncycastle::openpgp::PGPSecretKeyRingCollection
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::jcajce::JcaPGPObjectFactory
use bouncycastle::openpgp::operator::PGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::jcajce::JcaKeyFingerprintCalculator
use bouncycastle::openpgp::operator::jcajce::JcePGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::jcajce::JcePublicKeyDataDecryptorFactoryBuilder
use bouncycastle::openpgp::operator::jcajce::JcePublicKeyKeyEncryptionMethodGenerator
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::security

class that {

    static public func decryptFile(inputFileName: String, keyFileName: String, passwd: Array<Rune>, defaultFileName: String) {
    let in: InputStream = new BufferedInputStream(new FileInputStream(inputFileName))
    let keyIn: InputStream = new BufferedInputStream(new FileInputStream(keyFileName))
    decryptFile(in, keyIn, passwd, defaultFileName)
    keyIn.close()
    in.close()
    }

    static public func encryptFile(outputFileName: String, inputFileName: String, encKeyFileName: String, armor: Bool, withIntegrityCheck: Bool) {
    let out: OutputStream = new BufferedOutputStream(new FileOutputStream(outputFileName))
    let encKey: PGPPublicKey = PGPExampleUtil.readPublicKey(encKeyFileName)
    encryptFile(out, inputFileName, encKey, armor, withIntegrityCheck)
    out.close()
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    if (args.size == 0)        {
            stderr.println("usage: KeyBasedLargeFileProcessor -e|-d [-a|ai] file [secretKeyFile passPhrase|pubKeyFile]") {
        ;
            return
    }
    if (args[0].equals("-e"))        {
            if (args[1].equals("-a") || args[1].equals("-ai") || args[1].equals("-ia"))
            {
                encryptFile(args[2] + ".asc", args[2], args[3], true, (args[1].indexOf('i') > 0));
            }
            else if (args[1].equals("-i"))
            {
                encryptFile(args[2] + ".bpg", args[2], args[3], false, true);
            }
            else
            {
                encryptFile(args[1] + ".bpg", args[1], args[2], false, false) {
        ;
            }
    }
    else if (args[0].equals("-d"))        {
            decryptFile(args[1], args[2], args[3].toCharArray(), File(args[1]).getName() + ".out");
        }
    else        {
            stderr.println("usage: KeyBasedLargeFileProcessor -d|-e [-a|ai] file [secretKeyFile passPhrase|pubKeyFile]");
        }
    }

}