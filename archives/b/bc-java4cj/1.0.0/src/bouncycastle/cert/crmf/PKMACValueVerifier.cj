// PKMACValueVerifier.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.PKMACValueVerifier
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::cmp::PBMParameter
use bouncycastle::asn1::crmf::PKMACValue
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::MacCalculator
use bouncycastle::util::Arrays
use std::io

class PKMACValueVerifier {

    public func isValid(value: PKMACValue, password: Array<Rune>, keyInfo: SubjectPublicKeyInfo): Bool {
    builder.setParameters(PBMParameter.getInstance(value.getAlgId().getParameters()))
    let calculator: MacCalculator = builder.build(password)
    let macOut: OutputStream = calculator.getOutputStream()
    try        {
            macOut.write(keyInfo.getEncoded(ASN1Encoding.DER));

            macOut.close();
        }
    catch (IOException e)        {
            throw new CRMFException("exception encoding mac input: " + e.getMessage(), e);
        }
    return Arrays.constantTimeAreEqual(calculator.getMac(), value.getValue().getOctets())
    }

}