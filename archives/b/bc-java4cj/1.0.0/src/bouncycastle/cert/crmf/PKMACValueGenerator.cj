// PKMACValueGenerator.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.PKMACValueGenerator
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::crmf::PKMACValue
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::MacCalculator
use std::io

class PKMACValueGenerator {

    static public func generate(builder: PKMACBuilder, password: Array<Rune>, keyInfo: SubjectPublicKeyInfo): PKMACValue {
    let calculator: MacCalculator = builder.build(password)
    let macOut: OutputStream = calculator.getOutputStream()
    try        {
            macOut.write(keyInfo.getEncoded(ASN1Encoding.DER));

            macOut.close();
        }
    catch (IOException e)        {
            throw new CRMFException("exception encoding mac input: " + e.getMessage(), e);
        }
    return new PKMACValue(calculator.getAlgorithmIdentifier(), new DERBitString(calculator.getMac()))
    }

}