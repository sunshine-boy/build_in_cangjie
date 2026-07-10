// PKCS12PfxPduBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS12PfxPduBuilder
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DLSequence
use bouncycastle::asn1::pkcs::AuthenticatedSafe
use bouncycastle::asn1::pkcs::ContentInfo
use bouncycastle::asn1::pkcs::MacData
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::Pfx
use bouncycastle::cms::CMSEncryptedDataGenerator
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSProcessableByteArray
use bouncycastle::operator::OutputEncryptor
use std::io

class PKCS12PfxPduBuilder {

    public func addData(data: PKCS12SafeBag): PKCS12PfxPduBuilder {
    dataVector.append(new ContentInfo(PKCSObjectIdentifiers.data, new DEROctetString(new DLSequence(data.toASN1Structure()).getEncoded())))
    return this
    }

    public func addEncryptedData(dataEncryptor: OutputEncryptor, data: PKCS12SafeBag): PKCS12PfxPduBuilder {
    return addEncryptedData(dataEncryptor, new DERSequence(data.toASN1Structure()))
    }

    public func build(macCalcBuilder: PKCS12MacCalculatorBuilder, password: Array<Rune>): PKCS12PfxPdu {
    let auth: AuthenticatedSafe = AuthenticatedSafe.getInstance(new DLSequence(dataVector))
    var encAuth: Array<Int8>
    try        {
            encAuth = auth.getEncoded();
        }
    catch (IOException e)        {
            throw new PKCSException("unable to encode AuthenticatedSafe: " + e.getMessage(), e);
        }
    let mainInfo: ContentInfo = new ContentInfo(PKCSObjectIdentifiers.data, new DEROctetString(encAuth))
    var mData: MacData? = null
    if (macCalcBuilder != null)        {
            MacDataGenerator mdGen = new MacDataGenerator(macCalcBuilder);

            mData = mdGen.build(password, encAuth) {
    }
    //
    //
    // output the Pfx
    //
    the Pfx      //        Pfx pfx = new Pfx(mainInfo, mData)
    return PKCS12PfxPdu(pfx)
    }

}