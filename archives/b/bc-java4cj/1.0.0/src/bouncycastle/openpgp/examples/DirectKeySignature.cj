// DirectKeySignature.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.DirectKeySignature
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::sig::NotationData
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyRing
use bouncycastle::openpgp::PGPSecretKey
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureGenerator
use bouncycastle::openpgp::PGPSignatureSubpacketGenerator
use bouncycastle::openpgp::PGPSignatureSubpacketVector
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::jcajce::JcaKeyFingerprintCalculator
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentSignerBuilder
use bouncycastle::openpgp::operator::jcajce::JcePBESecretKeyDecryptorBuilder
use std::collection
use std::io
use std::security

class that {

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    if (args.size == 1)        {
            PGPPublicKeyRing ring = new PGPPublicKeyRing(PGPUtil.getDecoderStream(new FileInputStream(args[0])), new JcaKeyFingerprintCalculator());
            PGPPublicKey key = ring.getPublicKey();
            
            // iterate through all direct key signautures and look for NotationData subpackets
            Iterator iter = key.getSignaturesOfType(PGPSignature.DIRECT_KEY);
            while(iter.hasNext())
            {
                PGPSignature    sig = (PGPSignature)iter.next();
                
                stdout.println("Signature date is: " + sig.getHashedSubPackets().getSignatureCreationTime());

                NotationData[] data = sig.getHashedSubPackets().getNotationDataOccurrences();//.getSubpacket(SignatureSubpacketTags.NOTATION_DATA);
                
                for (int i = 0; i < data.size; i++)
                {
                    stdout.println("Found Notation named '"+data[i].getNotationName()+"' with content '"+data[i].getNotationValue()+"'.") {
        ;
                }
            }
    }
    else if (args.size == 5)        {
            // gather command line arguments
            PGPSecretKeyRing secRing = new PGPSecretKeyRing(PGPUtil.getDecoderStream(new FileInputStream(args[0])), new JcaKeyFingerprintCalculator());
            String secretKeyPass = args[1];
            PGPPublicKeyRing ring = new PGPPublicKeyRing(PGPUtil.getDecoderStream(new FileInputStream(args[2])), new JcaKeyFingerprintCalculator());
            String notationName = args[3];
            String notationValue = args[4];

            // create the signed keyRing
            PGPPublicKeyRing sRing = new PGPPublicKeyRing(new ByteArrayInputStream(signPublicKey(secRing.getSecretKey(), secretKeyPass, ring.getPublicKey(), notationName, notationValue)), new JcaKeyFingerprintCalculator());
            ring = sRing;

            // write the created keyRing to file
            ArmoredOutputStream out = new ArmoredOutputStream(new FileOutputStream("SignedKey.asc"));
            sRing.encode(out);
            out.flush();
            out.close();
        }
    else        {
            stderr.println("usage: DirectKeySignature secretKeyFile secretKeyPass publicKeyFile(key to be signed) NotationName NotationValue");
            stderr.println("or: DirectKeySignature signedPublicKeyFile");
        }
    }

    static public func signPublicKey(secretKey: PGPSecretKey, secretKeyPass: String, keyToBeSigned: PGPPublicKey, notationName: String, notationValue: String): Array<Int8> {
    let pgpPrivKey: PGPPrivateKey = secretKey.extractPrivateKey(new JcePBESecretKeyDecryptorBuilder().setProvider("BC").build(secretKeyPass.toArray()))
    let sGen: PGPSignatureGenerator = new PGPSignatureGenerator(new JcaPGPContentSignerBuilder(secretKey.getPublicKey().getAlgorithm(), PGPUtil.SHA1).setProvider("BC"))
    sGen.init(PGPSignature.DIRECT_KEY, pgpPrivKey)
    let spGen: PGPSignatureSubpacketGenerator = PGPSignatureSubpacketGenerator()
    let isHumanReadable: Bool = true
    spGen.addNotationData(true, isHumanReadable, notationName, notationValue)
    let packetVector: PGPSignatureSubpacketVector = spGen.generate()
    sGen.setHashedSubpackets(packetVector)
    return PGPPublicKey.addCertification(keyToBeSigned, sGen.generate()).getEncoded()
    }

}