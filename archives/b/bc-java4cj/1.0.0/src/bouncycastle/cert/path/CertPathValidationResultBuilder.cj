// CertPathValidationResultBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.path.CertPathValidationResultBuilder
// 模块: bouncycastle::cert::path

use bouncycastle::util::Integers
use std::collection

class CertPathValidationResultBuilder {

    public func build(): CertPathValidationResult {
    if (exceptions.size == 0)        {
            return new CertPathValidationResult(context) {
    }
    else        {
            return new CertPathValidationResult(context,
                toInts(certIndexes), toInts(ruleIndexes), (CertPathValidationException[])exceptions.toArray(new CertPathValidationException[exceptions.size]));
        }
    }

    public func addException(certIndex: Int64, ruleIndex: Int64, exception: CertPathValidationException) {
    this.certIndexes.append(certIndex)
    this.ruleIndexes.append(ruleIndex)
    this.exceptions.append(exception)
    }

    public func toInts(values: Int64): Array<Int64> {
    let rv: Array<Int64> = Array<Int64>(values.size)
    var i = 0
    while (i != rv.size) {
        rv[i] = ((Integer)values[i]).intValue()
        i++
    }
    return rv
    }

}