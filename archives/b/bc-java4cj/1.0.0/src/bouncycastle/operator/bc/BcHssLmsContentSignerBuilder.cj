// BcHssLmsContentSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcHssLmsContentSignerBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Signer
use bouncycastle::operator::OperatorCreationException
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::pqc::crypto::lms::HSSPrivateKeyParameters
use bouncycastle::pqc::crypto::lms::HSSPublicKeyParameters
use bouncycastle::pqc::crypto::lms::HSSSigner
use bouncycastle::pqc::crypto::lms::LMSPrivateKeyParameters
use bouncycastle::pqc::crypto::lms::LMSPublicKeyParameters
use bouncycastle::pqc::crypto::lms::LMSSigner
use std::io

class BcHssLmsContentSignerBuilder {

    public func createSigner(sigAlgId: AlgorithmIdentifier, digAlgId: AlgorithmIdentifier): Signer {
    return HssSigner()
    }

    public func init(forSigning: Bool, param: CipherParameters) {
    if (param instanceof HSSPublicKeyParameters || param instanceof HSSPrivateKeyParameters)            {
                signer = new HSSSigner() {
    }
    else if (param instanceof LMSPublicKeyParameters || param instanceof LMSPrivateKeyParameters)            {
                signer = new LMSSigner();
            }
    else            {
                throw new IllegalArgumentException("Incorrect Key Parameters");
            }
    signer.init(forSigning, param)
    }

    public func update(b: Int8) {
    stream.write(b)
    }

    public func generateSignature(): Array<Int8> {
    let msg: Array<Int8> = stream.toByteArray()
    stream.reset()
    return signer.generateSignature(msg)
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    let msg: Array<Int8> = stream.toByteArray()
    stream.reset()
    return signer.verifySignature(msg, signature)
    }

    public func reset() {
    stream.reset()
    }

}