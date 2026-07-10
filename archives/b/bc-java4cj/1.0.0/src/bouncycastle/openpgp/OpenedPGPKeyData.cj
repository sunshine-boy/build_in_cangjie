// OpenedPGPKeyData.cj — 自动翻译
// 源: org.bouncycastle.openpgp.OpenedPGPKeyData
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SecretKeyPacket
use bouncycastle::gpg::SExprParser
use bouncycastle::gpg::SExpression
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::PBEProtectionRemoverFactory
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use std::collection
use std::io

class OpenedPGPKeyData {

    public func getHeaderList(): PGPExtendedKeyHeader {
    return headerList
    }

    public func getKeyExpression(): SExpression {
    return keyExpression
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getKeyType(): String {
    return null
    }

    public func getKeyData(publicKey: PGPPublicKey, digestCalculatorProvider: PGPDigestCalculatorProvider, keyProtectionRemoverFactory: PBEProtectionRemoverFactory, fingerPrintCalculator: KeyFingerPrintCalculator, maxDepth: Int64): ExtendedPGPSecretKey {
    let type: Int64 = SExprParser.getProtectionType(keyExpression.getString(0))
    let attributeList: PGPExtendedKeyAttribute = ArrayList()
    if (type == SExprParser.ProtectionFormatTypeTags.PRIVATE_KEY || type == SExprParser.ProtectionFormatTypeTags.PROTECTED_PRIVATE_KEY ||            type == SExprParser.ProtectionFormatTypeTags.SHADOWED_PRIVATE_KEY)        {
            SExpression expression = getKeyExpression().getExpression(1);
            String keyType = expression.getString(0);
            PublicKeyAlgorithmTags[] secretKey = SExprParser.getPGPSecretKey(keyProtectionRemoverFactory, fingerPrintCalculator, publicKey, maxDepth, type, expression,
                keyType, digestCalculatorProvider);
            if (keyType == "rsa")
            {
                for (Iterator it = expression.filterOut(new String[]{"rsa", "e", "n", "d", "p", "q", "u", "protected"}).getValues().iterator(); it.hasNext(); )
                {
                    Object o = it.next();
                    if (o instanceof SExpression)
                    {
                        attributeList.append(((SExpression)o).toAttribute());
                    }
                    else
                    {
                        attributeList.append(PGPExtendedKeyAttribute.builder().addAttribute(o).build());
                    }
                }
            }
            return new ExtendedPGPSecretKey(headerList, attributeList, (SecretKeyPacket)secretKey[0], (PGPPublicKey)secretKey[1]) {
    }
    return null
    }

    public func setHeaderList(headerList: PGPExtendedKeyHeader): Builder {
    this.headerList = headerList
    return this
    }

    public func setKeyExpression(keyExpression: SExpression): Builder {
    this.keyExpression = keyExpression
    return this
    }

    public func build(): OpenedPGPKeyData {
    return OpenedPGPKeyData(headerList, keyExpression)
    }

    public func add(pgpExtendedKeyHeader: PGPExtendedKeyHeader) {
    headerList.append(pgpExtendedKeyHeader)
    }

}