// ETSISignedData.cj — 自动翻译
// 源: org.bouncycastle.its.ETSISignedData
// 模块: bouncycastle::its

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::its::operator::ECDSAEncoder
use bouncycastle::its::operator::ITSContentVerifierProvider
use bouncycastle::oer::Element
use bouncycastle::oer::OEREncoder
use bouncycastle::oer::OERInputStream
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataSigned
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content
use bouncycastle::oer::its::ieee1609dot2::Opaque
use bouncycastle::oer::its::ieee1609dot2::SignedData
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::template::etsi103097::EtsiTs103097Module
use bouncycastle::oer::its::template::ieee1609dot2::IEEE1609dot2
use bouncycastle::operator::ContentVerifier
use std::io

class ETSISignedData {

    public func signatureValid(verifierProvider: ITSContentVerifierProvider): Bool {
    let sig: Signature = signedData.getSignature()
    let verifier: ContentVerifier = verifierProvider[sig.getChoice(])
    let os: OutputStream = verifier.getOutputStream()
    os.write(OEREncoder.toByteArray(signedData.getTbsData(), IEEE1609dot2.ToBeSignedData.build()))
    os.close()
    return verifier.verify(ECDSAEncoder.toX962(signedData.getSignature()))
    }

    public func getEncoded(): Array<Int8> {
    return OEREncoder.toByteArray(new EtsiTs103097DataSigned(            Ieee1609Dot2Content                .signedData(signedData)        ), EtsiTs103097Module.EtsiTs103097Data_Signed.build())
    }

    public func getSignedData(): SignedData {
    return signedData
    }

}