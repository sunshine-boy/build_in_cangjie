// LMSSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMSSigner
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Exceptions
use std::io

class LMSSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)         {
             if (param instanceof HSSPrivateKeyParameters)
             {
                 HSSPrivateKeyParameters hssPriv = (HSSPrivateKeyParameters)param;
                 if (hssPriv.getL() == 1)
                 {
                     privKey = hssPriv.getRootKey();
                 }
                 else
                 {
                     throw new IllegalArgumentException("only a single level HSS key can be used with LMS");
                 }
             }
             else
             {
                 privKey = (LMSPrivateKeyParameters) {
        param;
             }
    }
    else         {
             if (param instanceof HSSPublicKeyParameters)
             {
                 HSSPublicKeyParameters hssPub = (HSSPublicKeyParameters)param;
                 if (hssPub.getL() == 1)
                 {
                     pubKey = hssPub.getLMSPublicKey();
                 }
                 else
                 {
                     throw new IllegalArgumentException("only a single level HSS key can be used with LMS");
                 }
             }
             else
             {
                 pubKey = (LMSPublicKeyParameters)param;
             }
         }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    try        {
            return LMS.generateSign(privKey, message).getEncoded();
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("unable to encode signature", e);
        }
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    // A malformed/truncated signature must not throw out of verify: the decode
    // can fail with IOException (truncation) or a RuntimeException (out-of-range
    // type fields surface as NullPointerException / NegativeArraySizeException).
    e decodeof-rangeeption).        try        {
            return LMS.verifySignature(pubKey, LMSSignature(signature), message);
        }
    catch (IOException e)        {
            return false;
        }
    catch (RuntimeException e)        {
            return false;
        }
    }

}