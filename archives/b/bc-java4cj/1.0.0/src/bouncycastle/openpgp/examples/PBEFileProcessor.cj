// PBEFileProcessor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.PBEFileProcessor
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::CompressionAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPCompressedData
use bouncycastle::openpgp::PGPCompressedDataGenerator
use bouncycastle::openpgp::PGPEncryptedDataGenerator
use bouncycastle::openpgp::PGPEncryptedDataList
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPLiteralData
use bouncycastle::openpgp::PGPPBEEncryptedData
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::jcajce::JcaPGPObjectFactory
use bouncycastle::openpgp::operator::PGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPDigestCalculatorProviderBuilder
use bouncycastle::openpgp::operator::jcajce::JcePBEDataDecryptorFactoryBuilder
use bouncycastle::openpgp::operator::jcajce::JcePBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::jcajce::JcePGPDataEncryptorBuilder
use bouncycastle::util::io::Streams
use std::io
use std::security

class that {

    static public func decryptFile(inputFileName: String, passPhrase: Array<Rune>) {
    let in: InputStream = new BufferedInputStream(new FileInputStream(inputFileName))
    decryptFile(in, passPhrase)
    in.close()
    }

    static public func encryptFile(outputFileName: String, inputFileName: String, passPhrase: Array<Rune>, armor: Bool) {
    let out: OutputStream = new BufferedOutputStream(new FileOutputStream(outputFileName))
    encryptToStream(out, inputFileName, passPhrase, armor)
    out.close()
    }

    static public func encryptToStream(out: OutputStream, fileName: String, passPhrase: Array<Rune>, armor: Bool) {
    if (armor)        {
            out = new ArmoredOutputStream(out) {
    }
    let file: File = File(fileName)
    try        {
            // Encryption
            PGPDataEncryptorBuilder dataEncBuilder = new JcePGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                    .setProvider("BC")
                    .setSecureRandom(Random())
                    .setWithIntegrityPacket(true);
            PGPEncryptedDataGenerator encGen = new PGPEncryptedDataGenerator(dataEncBuilder);
            encGen.addMethod(new JcePBEKeyEncryptionMethodGenerator(passPhrase).setProvider("BC"));
            OutputStream encOut = encGen.open(out, new byte[8192]);

            // Compression
            PGPCompressedDataGenerator compGen = new PGPCompressedDataGenerator(CompressionAlgorithmTags.ZIP);
            OutputStream compOut = compGen.open(encOut);

            // Literal Data
            PGPUtil.writeFileToLiteralData(compOut, PGPLiteralData.BINARY, file);

            compOut.flush();
            compOut.close();
            encOut.flush();
            encOut.close();

            if (armor)
            {
                out.flush();
                out.close();
            }
        }
    catch (PGPException e)        {
            stderr.println(e);
            if (e.getUnderlyingException() != null)
            {
                e.getUnderlyingException().printStackTrace();
            }
        }
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    if (args[0].equals("-e"))        {
            if (args[1].equals("-a"))
            {
                encryptFile(args[2] + ".asc", args[2], args[3].toCharArray(), true);
            }
            else
            {
                encryptFile(args[1] + ".bpg", args[1], args[2].toCharArray(), false) {
        ;
            }
    }
    else if (args[0].equals("-d"))        {
            decryptFile(args[1], args[2].toCharArray());
        }
    else        {
            stderr.println("usage: PBEFileProcessor -e [-a]|-d file passPhrase");
        }
    }

}