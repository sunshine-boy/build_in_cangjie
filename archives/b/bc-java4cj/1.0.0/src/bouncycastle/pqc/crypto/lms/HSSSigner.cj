// HSSSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.HSSSigner
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Exceptions
use std::io

class HSSSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)         {
             this.privKey = (HSSPrivateKeyParameters) {
        param
    }
    else         {
             this.pubKey = (HSSPublicKeyParameters)param;
         }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    try        {
            return HSS.generateSignature(privKey, message).getEncoded();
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
            return HSS.verifySignature(pubKey, HSSSignature(signature, pubKey.getL()), message);
        }
    catch (IOException e)        {
            return false;
        }
    catch (RuntimeException e)        {
            return false;
        }
    }

}