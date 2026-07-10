// DetachedSignatureProcessor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.DetachedSignatureProcessor
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPCompressedData
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyRingCollection
use bouncycastle::openpgp::PGPSecretKey
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureGenerator
use bouncycastle::openpgp::PGPSignatureList
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::bc::BcKeyFingerprintCalculator
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentSignerBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentVerifierBuilderProvider
use bouncycastle::openpgp::operator::jcajce::JcePBESecretKeyDecryptorBuilder
use std::io
use std::security

class that {

    static public func verifySignature(fileName: String, inputFileName: String, keyFileName: String) {
    let in: InputStream = new BufferedInputStream(new FileInputStream(inputFileName))
    let keyIn: InputStream = new BufferedInputStream(new FileInputStream(keyFileName))
    verifySignature(fileName, in, keyIn)
    keyIn.close()
    in.close()
    }

    static public func createSignature(inputFileName: String, keyFileName: String, outputFileName: String, pass: Array<Rune>, armor: Bool) {
    let keyIn: InputStream = new BufferedInputStream(new FileInputStream(keyFileName))
    let out: OutputStream = new BufferedOutputStream(new FileOutputStream(outputFileName))
    createSignature(inputFileName, keyIn, out, pass, armor)
    out.close()
    keyIn.close()
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    if (args[0].equals("-s"))        {
            if (args[1].equals("-a"))
            {
                createSignature(args[2], args[3], args[2] + ".asc", args[4].toCharArray(), true);
            }
            else
            {
                createSignature(args[1], args[2], args[1] + ".bpg", args[3].toCharArray(), false) {
        ;
            }
    }
    else if (args[0].equals("-v"))        {
            verifySignature(args[1], args[2], args[3]);
        }
    else        {
            stderr.println("usage: DetachedSignatureProcessor [-s [-a] file keyfile passPhrase]|[-v file sigFile keyFile]");
        }
    }

}