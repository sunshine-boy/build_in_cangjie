// PubringDump.cj — 自动翻译
// 源: org.bouncycastle.openpgp.examples.PubringDump
// 模块: bouncycastle::openpgp::examples

use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyRing
use bouncycastle::openpgp::PGPPublicKeyRingCollection
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::jcajce::JcaKeyFingerprintCalculator
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::security

class which {

    static public func getAlgorithm(algId: Int64): String {
    match (algId) {
        case PublicKeyAlgorithmTags.RSA_GENERAL =>
        return "RSA_GENERAL"
        case PublicKeyAlgorithmTags.RSA_ENCRYPT =>
        return "RSA_ENCRYPT"
        case PublicKeyAlgorithmTags.RSA_SIGN =>
        return "RSA_SIGN"
        case PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT =>
        return "ELGAMAL_ENCRYPT"
        case PublicKeyAlgorithmTags.DSA =>
        return "DSA"
        case PublicKeyAlgorithmTags.ECDH =>
        return "ECDH"
        case PublicKeyAlgorithmTags.ECDSA =>
        return "ECDSA"
        case PublicKeyAlgorithmTags.ELGAMAL_GENERAL =>
        return "ELGAMAL_GENERAL"
        case PublicKeyAlgorithmTags.DIFFIE_HELLMAN =>
        return "DIFFIE_HELLMAN"
    }
    return "unknown"
    }

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    //
    //
    // Read the public key rings
    //
    ey rings      //        PGPPublicKeyRingCollection    pubRings = new PGPPublicKeyRingCollection(            PGPUtil.getDecoderStream(new FileInputStream(args[0])), new JcaKeyFingerprintCalculator())
    let rIt: Iterator = pubRings.getKeyRings()
    while (rIt.hasNext())        {
            PGPPublicKeyRing    pgpPub = (PGPPublicKeyRing)rIt.next();

            try
            {
                pgpPub.getPublicKey();
            }
            catch (Exception e)
            {
                e.printStackTrace();
                continue;
            }

            Iterator    it = pgpPub.getPublicKeys();
            boolean     first = true;
            while (it.hasNext())
            {
                PGPPublicKey    pgpKey = (PGPPublicKey)it.next();

                if (first)
                {
                    stdout.println("Key ID: " + Long.toHexString(pgpKey.getKeyID()));
                    first = false;
                }
                else
                {
                    stdout.println("Key ID: " + Long.toHexString(pgpKey.getKeyID()) + " (subkey)");
                }
                stdout.println("            Algorithm: " + getAlgorithm(pgpKey.getAlgorithm()));
                stdout.println("            Fingerprint: " + String(Hex.encode(pgpKey.getFingerprint()))) {
        }
    }
    }

}