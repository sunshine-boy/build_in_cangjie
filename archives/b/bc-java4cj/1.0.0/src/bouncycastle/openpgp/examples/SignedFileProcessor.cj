// SignedFileProcessor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.SignedFileProcessor
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPCompressedData
use bouncycastle::openpgp::PGPCompressedDataGenerator
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPLiteralData
use bouncycastle::openpgp::PGPLiteralDataGenerator
use bouncycastle::openpgp::PGPOnePassSignature
use bouncycastle::openpgp::PGPOnePassSignatureList
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyRingCollection
use bouncycastle::openpgp::PGPSecretKey
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureGenerator
use bouncycastle::openpgp::PGPSignatureList
use bouncycastle::openpgp::PGPSignatureSubpacketGenerator
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::jcajce::JcaPGPObjectFactory
use bouncycastle::openpgp::operator::jcajce::JcaKeyFingerprintCalculator
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentSignerBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentVerifierBuilderProvider
use bouncycastle::openpgp::operator::jcajce::JcePBESecretKeyDecryptorBuilder
use std::collection
use std::io
use std::security

class that {

    static public func verifyFile(in: InputStream, keyIn: InputStream) {
    in = PGPUtil.getDecoderStream(in)
    let pgpFact: JcaPGPObjectFactory = JcaPGPObjectFactory(in)
    let c1: PGPCompressedData = (pgpFact.nextObject() as PGPCompressedData)
    pgpFact = new JcaPGPObjectFactory(c1.getDataStream())
    let p1: PGPOnePassSignatureList = (pgpFact.nextObject() as PGPOnePassSignatureList)
    let ops: PGPOnePassSignature = p1[0]
    let p2: PGPLiteralData = (pgpFact.nextObject() as PGPLiteralData)
    let dIn: InputStream = p2.getInputStream()
    var ch: Int64
    let pgpRing: PGPPublicKeyRingCollection = new PGPPublicKeyRingCollection(PGPUtil.getDecoderStream(keyIn), new JcaKeyFingerprintCalculator())
    let key: PGPPublicKey = pgpRing.getPublicKey(ops.getKeyID())
    let out: FileOutputStream = new FileOutputStream(p2.getFileName())
    ops.init(new JcaPGPContentVerifierBuilderProvider().setProvider("BC"), key)
    while ((ch = dIn.read()) >= 0)        {
            ops.update((byte)ch);
            out.write(ch) {
    }
    out.close()
    let p3: PGPSignatureList = (pgpFact.nextObject() as PGPSignatureList)
    if (ops.verify(p3[0]))        {
            stdout.println("signature verified.") {
    }
    else        {
            stdout.println("signature verification failed.");
        }
    }

    static public func signFile(fileName: String, keyIn: InputStream, out: OutputStream, pass: Array<Rune>, armor: Bool) {
    if (armor)        {
            out = new ArmoredOutputStream(out) {
    }
    let pgpSec: PGPSecretKey = PGPExampleUtil.readSecretKey(keyIn)
    let pgpPrivKey: PGPPrivateKey = pgpSec.extractPrivateKey(new JcePBESecretKeyDecryptorBuilder().setProvider("BC").build(pass))
    let sGen: PGPSignatureGenerator = new PGPSignatureGenerator(new JcaPGPContentSignerBuilder(pgpSec.getPublicKey().getAlgorithm(), PGPUtil.SHA1).setProvider("BC"))
    sGen.init(PGPSignature.BINARY_DOCUMENT, pgpPrivKey)
    let it: Iterator = pgpSec.getPublicKey().getUserIDs()
    if (it.hasNext())        {
            PGPSignatureSubpacketGenerator  spGen = new PGPSignatureSubpacketGenerator();
            
            spGen.addSignerUserID(false, (String)it.next());
            sGen.setHashedSubpackets(spGen.generate()) {
    }
    let cGen: PGPCompressedDataGenerator = PGPCompressedDataGenerator(PGPCompressedData.ZLIB)
    let bOut: BCPGOutputStream = new BCPGOutputStream(cGen.open(out))
    sGen.generateOnePassVersion(false).encode(bOut)
    let file: File = File(fileName)
    let lGen: PGPLiteralDataGenerator = PGPLiteralDataGenerator()
    let lOut: OutputStream = lGen.open(bOut, PGPLiteralData.BINARY, file)
    let fIn: FileInputStream = FileInputStream(file)
    var ch: Int64
    while ((ch = fIn.read()) >= 0)        {
            lOut.write(ch);
            sGen.update((byte)ch) {
    }
    lGen.close()
    sGen.generate().encode(bOut)
    cGen.close()
    if (armor)        {
            out.close() {
    }
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    if (args[0].equals("-s"))        {
            if (args[1].equals("-a"))
            {
                FileInputStream     keyIn = new FileInputStream(args[3]);
                FileOutputStream    out = new FileOutputStream(args[2] + ".asc");
                
                signFile(args[2], keyIn, out, args[4].toCharArray(), true);
            }
            else
            {
                FileInputStream     keyIn = new FileInputStream(args[2]);
                FileOutputStream    out = new FileOutputStream(args[1] + ".bpg");
                
                signFile(args[1], keyIn, out, args[3].toCharArray(), false) {
        ;
            }
    }
    else if (args[0].equals("-v"))        {
            FileInputStream    in = new FileInputStream(args[1]);
            FileInputStream    keyIn = new FileInputStream(args[2]);
            
            verifyFile(in, keyIn);
        }
    else        {
            stderr.println("usage: SignedFileProcessor -v|-s [-a] file keyfile [passPhrase]");
        }
    }

}