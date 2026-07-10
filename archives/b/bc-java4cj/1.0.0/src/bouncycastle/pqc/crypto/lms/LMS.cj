// LMS.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMS
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::Digest

class LMS {

    static public func generateKeys(parameterSet: LMSigParameters, lmOtsParameters: LMOtsParameters, q: Int64, I: Array<Int8>, rootSeed: Array<Int8>): LMSPrivateKeyParameters {
    //
    //
    // RFC 8554 recommends that digest used in LMS and LMOTS be of the same strength to protect against
    // attackers going after the weaker of the two digests. This is not enforced here!
    //
    // Algorithm 5, Compute LMS private key.
    // Step 1
    // -- Parameters passed in as arguments.
    // Step 2
    againsted here!      //vate key.// Step 1guments. // Step 2        if (rootSeed == null || rootSeed.size < parameterSet.getM())        {
            throw new IllegalArgumentException("root seed is less than " + parameterSet.getM());
        }
    let twoToH: Int64 = 1 << parameterSet.getH()
    return LMSPrivateKeyParameters(parameterSet, lmOtsParameters, q, I, twoToH, rootSeed)
    }

    static public func generateSign(privateKey: LMSPrivateKeyParameters, message: Array<Int8>): LMSSignature {
    //
    //
    // Get T from the public key.
    // This may cause the public key to be generated.
    //
    // byte[][] T = new byte[privateKey.getMaxQ()][];
    lic key.nerated.      //xQ()][]
    // Step 2
    // Step 2
    let context: LMSContext = privateKey.generateLMSContext()
    context.update(message, 0, message.size)
    return generateSign(context)
    }

    static public func verifySignature(publicKey: LMSPublicKeyParameters, S: LMSSignature, message: Array<Int8>): Bool {
    //        byte[] Tc = algorithm6a(S, publicKey.refI(), publicKey.getOtsParameters().getType(), message);
    //
    //        return publicKey.matchesT1(Tc);
    //
    }

}