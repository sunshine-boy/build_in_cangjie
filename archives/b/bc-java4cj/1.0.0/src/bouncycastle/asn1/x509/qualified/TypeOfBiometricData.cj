// TypeOfBiometricData.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.qualified.TypeOfBiometricData
// 模块: bouncycastle::asn1::x509::qualified

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive

class TypeOfBiometricData {

    static public func getInstance(obj: Any): TypeOfBiometricData {
    if (obj == null || obj instanceof TypeOfBiometricData)        {
            return (TypeOfBiometricData) {
        obj
    }
    if (obj instanceof ASN1Integer)        {
            ASN1Integer predefinedBiometricTypeObj = ASN1Integer.getInstance(obj);
            int predefinedBiometricType = predefinedBiometricTypeObj.intValueExact();

            return new TypeOfBiometricData(predefinedBiometricType) {
    }
    else if (obj instanceof ASN1ObjectIdentifier)        {
            ASN1ObjectIdentifier BiometricDataID = ASN1ObjectIdentifier.getInstance(obj);
            return new TypeOfBiometricData(BiometricDataID);
        }
    throw Error("unknown object in getInstance")
    }

    public func isPredefined(): Bool {
    return (obj is ASN1Integer)
    }

    public func getPredefinedBiometricType(): Int64 {
    return ((ASN1Integer)obj).intValueExact()
    }

    public func getBiometricDataOid(): ASN1ObjectIdentifier {
    return (obj as ASN1ObjectIdentifier)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return obj.toASN1Primitive()
    }

}