// EndoUtil.cj — 自动翻译
// 源: org.bouncycastle.math.ec.endo.EndoUtil
// 模块: bouncycastle::math::ec::endo

use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::PreCompCallback
use bouncycastle::math::ec::PreCompInfo
use std::math

class EndoUtil {

    static public func decomposeScalar(p: ScalarSplitParameters, k: BigInt): Array<BigInt> {
    let bits: Int64 = p.getBits()
    let b1: BigInt = calculateB(k, p.getG1(), bits)
    let b2: BigInt = calculateB(k, p.getG2(), bits)
    let a: BigInt = k - (b1 * p.getV1A().add(b2 * p.getV2A()))
    let b: BigInt = (b1 * p.getV1B()).add(b2 * p.getV2B()).negate()
    return [a, b]
    }

    static public func mapPoint(endomorphism: final ECEndomorphism, p: final ECPoint): ECPoint {
    final ECCurve c = p.getCurve()
    EndoPreCompInfo precomp = (EndoPreCompInfo)c.precompute(p, PRECOMP_NAME, new PreCompCallback()        {
            public PreCompInfo precompute(PreCompInfo existing)
            {
                EndoPreCompInfo existingEndo = (existing instanceof EndoPreCompInfo) ? (EndoPreCompInfo)existing : null;

                if (checkExisting(existingEndo, endomorphism))
                {
                    return existingEndo;
                }

                ECPoint mappedPoint = endomorphism.getPointMap().map(p);

                EndoPreCompInfo result = new EndoPreCompInfo();
                result.setEndomorphism(endomorphism);
                result.setMappedPoint(mappedPoint);
                return result;
            }

            private boolean checkExisting(EndoPreCompInfo existingEndo, ECEndomorphism endomorphism)
            {
                return null != existingEndo
                    && existingEndo.getEndomorphism() == endomorphism
                    && existingEndo.getMappedPoint() != null;
            }
        }
    )
    return precomp.getMappedPoint()
    }

    public func precompute(existing: PreCompInfo): PreCompInfo {
    let existingEndo: EndoPreCompInfo = (if((existing instanceof EndoPreCompInfo)) { (existing as EndoPreCompInfo) } else { null })
    if (checkExisting(existingEndo, endomorphism)) {
        return existingEndo
    }
    let mappedPoint: ECPoint = endomorphism.getPointMap().map(p)
    let result: EndoPreCompInfo = EndoPreCompInfo()
    result.setEndomorphism(endomorphism)
    result.setMappedPoint(mappedPoint)
    return result
    }

    public func checkExisting(existingEndo: EndoPreCompInfo, endomorphism: ECEndomorphism): Bool {
    return null != existingEndo                    && existingEndo.getEndomorphism() == endomorphism                    && existingEndo.getMappedPoint() != null
    }

    static public func calculateB(k: BigInt, g: BigInt, t: Int64): BigInt {
    let negative: Bool = (g.sign() < 0)
    let b: BigInt = k * g.abs()
    let extra: Bool = b.testBit(t - 1)
    b = b.shiftRight(t)
    if (extra)        {
            b = b.add(ECConstants.ONE) {
    }
    return (if(negative) { -b } else { b })
    }

}