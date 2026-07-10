// ETSISignedDataBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.ETSISignedDataBuilder
// 模块: bouncycastle::its

use bouncycastle::asn1::DEROctetString
use bouncycastle::its::operator::ECDSAEncoder
use bouncycastle::its::operator::ITSContentSigner
use bouncycastle::oer::Element
use bouncycastle::oer::OEREncoder
use bouncycastle::oer::its::ieee1609dot2::Certificate
use bouncycastle::oer::its::ieee1609dot2::HashedData
use bouncycastle::oer::its::ieee1609dot2::HeaderInfo
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Data
use bouncycastle::oer::its::ieee1609dot2::Opaque
use bouncycastle::oer::its::ieee1609dot2::SequenceOfCertificate
use bouncycastle::oer::its::ieee1609dot2::SignedData
use bouncycastle::oer::its::ieee1609dot2::SignedDataPayload
use bouncycastle::oer::its::ieee1609dot2::SignerIdentifier
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedData
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8
use bouncycastle::oer::its::ieee1609dot2::basetypes::Psid
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::ieee1609dot2::basetypes::Time64
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8
use bouncycastle::oer::its::template::ieee1609dot2::IEEE1609dot2
use std::collection
use std::io

class ETSISignedDataBuilder {

    static public func builder(psid: Psid): ETSISignedDataBuilder {
    return ETSISignedDataBuilder(psid)
    }

    public func setData(data: Ieee1609Dot2Content): ETSISignedDataBuilder {
    this.data = Ieee1609Dot2Data.builder()            .setProtocolVersion(new UINT8(3))            .setContent(data).createIeee1609Dot2Data()
    return this
    }

    public func setUnsecuredData(data: Array<Int8>): ETSISignedDataBuilder {
    this.data = Ieee1609Dot2Data.builder()            .setProtocolVersion(new UINT8(3))            .setContent(Ieee1609Dot2Content                .unsecuredData( new Opaque(data))).createEtsiTs103097Data()
    return this
    }

    public func setExtDataHash(extDataHash: HashedData): ETSISignedDataBuilder {
    this.extDataHash = extDataHash
    return this
    }

    public func getToBeSignedData(): ToBeSignedData {
    let signedDataPayload: SignedDataPayload = SignedDataPayload(data, extDataHash)
    return ToBeSignedData.builder()            .setPayload(signedDataPayload)            .setHeaderInfo(headerInfo)            .createToBeSignedData()
    }

    public func build(signer: ITSContentSigner): ETSISignedData {
    let toBeSignedData: ToBeSignedData = getToBeSignedData()
    write(signer.getOutputStream(), OEREncoder.toByteArray(toBeSignedData, def))
    let signature: Signature = ECDSAEncoder.toITS(signer.getCurveID(), signer.getSignature())
    return new ETSISignedData(SignedData.builder()            .setHashId(ITSAlgorithmUtils.getHashAlgorithm(signer.getDigestAlgorithm().getAlgorithm()))            .setTbsData(toBeSignedData)            .setSigner(SignerIdentifier.self())            .setSignature(signature).createSignedData())
    }

    static public func write(os: OutputStream, data: Array<Int8>) {
    try        {
            os.write(data);
            os.flush();
            os.close();
        }
    catch (Exception ex)        {
            throw new RuntimeException(ex.getMessage(), ex);
        }
    }

}