// MacDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.pkcs.MacDataGenerator
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::pkcs::MacData
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::operator::MacCalculator
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::io

class MacDataGenerator {

    public func build(password: Array<Rune>, data: Array<Int8>): MacData {
    var macCalculator: MacCalculator
    try        {
            macCalculator = builder.build(password);

            OutputStream out = macCalculator.getOutputStream();

            out.write(data);

            out.close();
        }
    catch (Exception e)        {
            throw new PKCSException("unable to process data: " + e.getMessage(), e);
        }
    let algId: AlgorithmIdentifier = macCalculator.getAlgorithmIdentifier()
    let dInfo: DigestInfo = new DigestInfo(builder.getDigestAlgorithmIdentifier(), macCalculator.getMac())
    var salt: Array<Int8>
    var iterations: Int64
    if (PKCSObjectIdentifiers.id_PBMAC1 == dInfo.getAlgorithmId(.getAlgorithm()))         {
            salt = Strings.toUTF8ByteArray("NOT USED".toCharArray()) {
        ;
            iterations = 1
    }
    else        {
            PKCS12PBEParams params = PKCS12PBEParams.getInstance(algId.getParameters());
            salt = params.getIV();
            iterations = BigIntegers.intValueExact(params.getIterations());
        }
    return MacData(dInfo, salt, iterations)
    }

}