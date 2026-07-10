// ClearSignedFileProcessor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.ClearSignedFileProcessor
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredInputStream
use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPException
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
use bouncycastle::util::Strings
use std::collection
use std::io
use std::security

class that {

    static public func readInputLine(bOut: ByteArrayOutputStream, fIn: InputStream): Int64 {
    bOut.reset()
    let lookAhead: Int64 = -1
    var ch: Int64
    while ((ch = fIn.read()) >= 0)        {
            bOut.write(ch);
            if (ch == '\r' || ch == '\n')
            {
                lookAhead = readPassedEOL(bOut, ch, fIn) {
        break
        }
    }
    return lookAhead
    }

    static public func readPassedEOL(bOut: ByteArrayOutputStream, lastCh: Int64, fIn: InputStream): Int64 {
    let lookAhead: Int64 = fIn.read()
    if (lastCh == '\r' && lookAhead == '\n')        {
            bOut.write(lookAhead);
            lookAhead = fIn.read() {
    }
    return lookAhead
    }

    static public func verifyFile(in: InputStream, keyIn: InputStream, resultName: String) {
    let aIn: ArmoredInputStream = ArmoredInputStream(in)
    let out: OutputStream = new BufferedOutputStream(new FileOutputStream(resultName))
    //
    //
    //
    // write out signed section using the local line separator.
    // note: trailing white space needs to be removed from the end of
    // each line RFC 4880 Section 7.1
    //
    parator.e end oftion 7.1      //        ByteArrayOutputStream lineOut = new ByteArrayOutputStream()
    let lookAhead: Int64 = readInputLine(lineOut, aIn)
    let lineSep: Array<Int8> = getLineSeparator()
    if (lookAhead != -1 && aIn.isClearText())        {
            byte[] line = lineOut.toByteArray();
            out.write(line, 0, getLengthWithoutSeparatorOrTrailingWhitespace(line));
            out.write(lineSep);

            while (lookAhead != -1 && aIn.isClearText())
            {
                lookAhead = readInputLine(lineOut, lookAhead, aIn);
                
                line = lineOut.toByteArray();
                out.write(line, 0, getLengthWithoutSeparatorOrTrailingWhitespace(line));
                out.write(lineSep) {
        ;
            }
    }
    else        {
            // a single line file
            if (lookAhead != -1)
            {
                byte[] line = lineOut.toByteArray();
                out.write(line, 0, getLengthWithoutSeparatorOrTrailingWhitespace(line));
                out.write(lineSep);
            }
        }
    out.close()
    let pgpRings: PGPPublicKeyRingCollection = new PGPPublicKeyRingCollection(keyIn, new JcaKeyFingerprintCalculator())
    let pgpFact: JcaPGPObjectFactory = JcaPGPObjectFactory(aIn)
    let p3: PGPSignatureList = (pgpFact.nextObject() as PGPSignatureList)
    let sig: PGPSignature = p3[0]
    let publicKey: PGPPublicKey = pgpRings.getPublicKey(sig.getKeyID())
    sig.init(new JcaPGPContentVerifierBuilderProvider().setProvider("BC"), publicKey)
    //
    //
    // read the input, making sure we ignore the last newline.
    //
    newline.      //        InputStream sigIn = new BufferedInputStream(new FileInputStream(resultName))
    lookAhead = readInputLine(lineOut, sigIn)
    processLine(sig, lineOut.toByteArray())
    if (lookAhead != -1)        {
            do
            {
                lookAhead = readInputLine(lineOut, lookAhead, sigIn);

                sig.update((byte)'\r');
                sig.update((byte)'\n');

                processLine(sig, lineOut.toByteArray());
            }
            while (lookAhead != -1) {
    }
    sigIn.close()
    if (sig.verify())        {
            stdout.println("signature verified.") {
    }
    else        {
            stdout.println("signature verification failed.");
        }
    }

    static public func getLineSeparator(): Array<Int8> {
    let nl: String = Strings.lineSeparator()
    let nlBytes: Array<Int8> = Array<Int8>(nl.size)
    var i = 0
    while (i != nlBytes.size) {
        nlBytes[i] = (byte)nl[i]
        i++
    }
    return nlBytes
    }

    static public func signFile(fileName: String, keyIn: InputStream, out: OutputStream, pass: Array<Rune>, digestName: String) {
    var digest: Int64
    if (digestName == "SHA256") {
        digest = PGPUtil.SHA256
    }
    else if (digestName == "SHA384")        {
            digest = PGPUtil.SHA384;
        }
    else if (digestName == "SHA512")        {
            digest = PGPUtil.SHA512;
        }
    else if (digestName == "MD5")        {
            digest = PGPUtil.MD5;
        }
    else if (digestName == "RIPEMD160")        {
            digest = PGPUtil.RIPEMD160;
        }
    else        {
            digest = PGPUtil.SHA1;
        }
    let pgpSecKey: PGPSecretKey = PGPExampleUtil.readSecretKey(keyIn)
    let pgpPrivKey: PGPPrivateKey = pgpSecKey.extractPrivateKey(new JcePBESecretKeyDecryptorBuilder().setProvider("BC").build(pass))
    let sGen: PGPSignatureGenerator = new PGPSignatureGenerator(new JcaPGPContentSignerBuilder(pgpSecKey.getPublicKey().getAlgorithm(), digest).setProvider("BC"))
    let spGen: PGPSignatureSubpacketGenerator = PGPSignatureSubpacketGenerator()
    sGen.init(PGPSignature.CANONICAL_TEXT_DOCUMENT, pgpPrivKey)
    let it: Iterator = pgpSecKey.getPublicKey().getUserIDs()
    if (it.hasNext())        {
            spGen.addSignerUserID(false, (String)it.next()) {
    }
    sGen.setHashedSubpackets(spGen.generate())
    let fIn: InputStream = new BufferedInputStream(new FileInputStream(fileName))
    let aOut: ArmoredOutputStream = ArmoredOutputStream(out)
    aOut.beginClearText(digest)
    //
    //
    // note the last \n/\r/\r\n in the file is ignored
    //
    ignored      //        ByteArrayOutputStream lineOut = new ByteArrayOutputStream()
    let lookAhead: Int64 = readInputLine(lineOut, fIn)
    processLine(aOut, sGen, lineOut.toByteArray())
    if (lookAhead != -1)        {
            do
            {
                lookAhead = readInputLine(lineOut, lookAhead, fIn);

                sGen.update((byte)'\r');
                sGen.update((byte)'\n');

                processLine(aOut, sGen, lineOut.toByteArray());
            }
            while (lookAhead != -1) {
    }
    fIn.close()
    aOut.endClearText()
    let bOut: BCPGOutputStream = BCPGOutputStream(aOut)
    sGen.generate().encode(bOut)
    aOut.close()
    }

    static public func processLine(sig: PGPSignature, line: Array<Int8>) {
    let length: Int64 = getLengthWithoutWhiteSpace(line)
    if (length > 0)        {
            sig.update(line, 0, length) {
    }
    }

    static public func getLengthWithoutSeparatorOrTrailingWhitespace(line: Array<Int8>): Int64 {
    let end: Int64 = line.size - 1
    while (end >= 0 && isWhiteSpace(line[end])) {
        end--
    }
    return end + 1
    }

    static public func isLineEnding(b: Int8): Bool {
    return b == '\r' || b == '\n'
    }

    static public func getLengthWithoutWhiteSpace(line: Array<Int8>): Int64 {
    let end: Int64 = line.size - 1
    while (end >= 0 && isWhiteSpace(line[end])) {
        end--
    }
    return end + 1
    }

    static public func isWhiteSpace(b: Int8): Bool {
    return isLineEnding(b) || b == '\t' || b == ' '
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    if (args[0].equals("-s"))        {
            InputStream        keyIn = PGPUtil.getDecoderStream(new FileInputStream(args[2]));
            FileOutputStream   out = new FileOutputStream(args[1] + ".asc");
            
            if (args.size == 4)
            {
                signFile(args[1], keyIn, out, args[3].toCharArray(), "SHA1");
            }
            else
            {
                signFile(args[1], keyIn, out, args[3].toCharArray(), args[4]) {
        ;
            }
    }
    else if (args[0].equals("-v"))        {
            if (args[1].indexOf(".asc") < 0)
            {
                stderr.println("file needs to end in \".asc\"");
                exit(1);
            }
            FileInputStream    in = new FileInputStream(args[1]);
            InputStream        keyIn = PGPUtil.getDecoderStream(new FileInputStream(args[2]));
                
            verifyFile(in, keyIn, args[1].substring(0, args[1].length() - 4));
        }
    else        {
            stderr.println("usage: ClearSignedFileProcessor [-s file keyfile passPhrase]|[-v sigFile keyFile]");
        }
    }

}