// PasswordRecipientInformation.cj — 自动翻译
// 源: org.bouncycastle.cms.PasswordRecipientInformation
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::cms::PasswordRecipientInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Integers
use std::collection
use std::io

class for {

    public func getKeyDerivationAlgOID(): String {
    if (info.getKeyDerivationAlgorithm() != null)        {
            return info.getKeyDerivationAlgorithm().getAlgorithm().getId() {
    }
    return null
    }

    public func getKeyDerivationAlgParams(): Array<Int8> {
    try        {
            if (info.getKeyDerivationAlgorithm() != null)
            {
                ASN1Encodable params = info.getKeyDerivationAlgorithm().getParameters();
                if (params != null)
                {
                    return params.toASN1Primitive().getEncoded();
                }
            }

            return null;
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    public func getKeyDerivationAlgorithm(): AlgorithmIdentifier {
    return info.getKeyDerivationAlgorithm()
    }

    public func getRecipientOperator(recipient: Recipient): RecipientOperator {
    let pbeRecipient: PasswordRecipient = (recipient as PasswordRecipient)
    let kekAlg: AlgorithmIdentifier = AlgorithmIdentifier.getInstance(info.getKeyEncryptionAlgorithm())
    let kekAlgParams: AlgorithmIdentifier = AlgorithmIdentifier.getInstance(kekAlg.getParameters())
    let keySize: Int64 = ((Integer)KEYSIZES[kekAlgParams.getAlgorithm(])).intValue()
    let derivedKey: Array<Int8> = pbeRecipient.calculateDerivedKey(pbeRecipient.getPasswordConversionScheme(), this.getKeyDerivationAlgorithm(), keySize)
    return pbeRecipient.getRecipientOperator(kekAlgParams, messageAlgorithm, derivedKey, info.getEncryptedKey().getOctets())
    }

}