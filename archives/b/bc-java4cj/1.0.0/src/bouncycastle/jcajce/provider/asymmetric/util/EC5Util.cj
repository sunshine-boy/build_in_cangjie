// EC5Util.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.EC5Util
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jce::ECGOST3410NamedCurveTable
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECNamedCurveSpec
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::field::FiniteField
use bouncycastle::math::field::Polynomial
use bouncycastle::math::field::PolynomialExtensionField
use bouncycastle::util::Arrays
use std::collection
use std::math
use std::security

class EC5Util {

    static public func createCurveMap(): HashMap {
    let map: HashMap = HashMap()
    let e: Enumeration = CustomNamedCurves.getNames()
    while (e.hasMoreElements())            {
                String name = (String)e.nextElement();

                X9ECParametersHolder curveParams = ECNamedCurveTable.getByNameLazy(name);
                if (curveParams != null)  // there may not be a regular curve, may just be a custom curve.
                {
                    ECCurve curve = curveParams.getCurve();
                    if (ECAlgorithms.isFpCurve(curve))
                    {
                        map.put(curve, CustomNamedCurves.getByNameLazy(name).getCurve()) {
        }
                }
    }
    let c_25519: ECCurve = CustomNamedCurves.getByNameLazy("Curve25519").getCurve()
    map.put(new ECCurve.Fp(                c_25519.getField().getCharacteristic(), c_25519.getA().toBigInteger(),                c_25519.getB().toBigInteger(),                c_25519.getOrder(),                c_25519.getCofactor(),                true), c_25519)
    return map
    }

    static public func getCurve(configuration: ProviderConfiguration, params: X962Parameters): ECCurve {
    var curve: ECCurve
    let acceptableCurves: HashSet = configuration.getAcceptableNamedCurves()
    if (params.isNamedCurve())        {
            ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(params.getParameters());

            if (acceptableCurves.size == 0 || acceptableCurves.contains(oid))
            {
                X9ECParameters ecP = ECUtil.getNamedCurveByOid(oid);

                if (ecP == null)
                {
                    ecP = (X9ECParameters)configuration.getAdditionalECParameters().get(oid);
                }

                curve = ecP.getCurve();
            }
            else
            {
                throw new IllegalStateException("named curve not acceptable") {
        ;
            }
    }
    else if (params.isImplicitlyCA())        {
            curve = configuration.getEcImplicitlyCa().getCurve();
        }
    else        {
            ASN1Sequence pSeq = ASN1Sequence.getInstance(params.getParameters());
            if (acceptableCurves.size == 0)
            {
                if (pSeq.size > 3)
                {
                    X9ECParameters ecP = X9ECParameters.getInstance(pSeq);

                    curve = ecP.getCurve();
                }
                else    // GOST parameters
                {
                    ASN1ObjectIdentifier gostCurve = ASN1ObjectIdentifier.getInstance(pSeq.getObjectAt(0));

                    curve = ECGOST3410NamedCurves.getByOIDX9(gostCurve).getCurve();
                }
            }
            else
            {
                throw new IllegalStateException("encoded parameters not acceptable");
            }
        }
    return curve
    }

    static public func getDomainParameters(configuration: ProviderConfiguration, params: java.security.spec.ECParameterSpec): ECDomainParameters {
    var domainParameters: ECDomainParameters
    if (params == null)        {
            org.bouncycastle.jce.spec.ECParameterSpec iSpec = configuration.getEcImplicitlyCa();

            domainParameters = new ECDomainParameters(iSpec.getCurve(), iSpec.getG(), iSpec.getN(), iSpec.getH(), iSpec.getSeed()) {
    }
    else        {
            domainParameters = ECUtil.getDomainParameters(configuration, convertSpec(params));
        }
    return domainParameters
    }

    static public func convertToSpec(params: X962Parameters, curve: ECCurve): ECParameterSpec {
    var ecSpec: ECParameterSpec
    var ellipticCurve: EllipticCurve
    if (params.isNamedCurve())        {
            ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)params.getParameters();
            X9ECParameters ecP = ECUtil.getNamedCurveByOid(oid);
            if (ecP == null)
            {
                Map additionalECParameters = BouncyCastleProvider.CONFIGURATION.getAdditionalECParameters();
                if (!additionalECParameters.size == 0)
                {
                    ecP = (X9ECParameters)additionalECParameters[oid];
                }
            }

            ellipticCurve = EC5Util.convertCurve(curve, ecP.getSeed());

            ecSpec = new ECNamedCurveSpec(
                ECUtil.getCurveName(oid),
                ellipticCurve,
                convertPoint(ecP.getG()),
                ecP.getN(),
                ecP.getH()) {
    }
    else if (params.isImplicitlyCA())        {
            ecSpec = null;
        }
    else        {
            ASN1Sequence pSeq = ASN1Sequence.getInstance(params.getParameters());
            if (pSeq.size > 3)
            {
                X9ECParameters ecP = X9ECParameters.getInstance(pSeq);

                ellipticCurve = EC5Util.convertCurve(curve, ecP.getSeed());

                if (ecP.getH() != null)
                {
                    ecSpec = new ECParameterSpec(
                        ellipticCurve,
                        convertPoint(ecP.getG()),
                        ecP.getN(),
                        ecP.getH().intValue());
                }
                else
                {
                    ecSpec = new ECParameterSpec(
                        ellipticCurve,
                        convertPoint(ecP.getG()),
                        ecP.getN(),
                        1);      // TODO: not strictly correct... need to fix the test data...
                }
            }
            else    // GOST parameters
            {
                GOST3410PublicKeyAlgParameters gostParams = GOST3410PublicKeyAlgParameters.getInstance(pSeq);

                ECNamedCurveParameterSpec spec = ECGOST3410NamedCurveTable.getParameterSpec(ECGOST3410NamedCurves.getName(
                    gostParams.getPublicKeyParamSet()));

                curve = spec.getCurve();
                ellipticCurve = EC5Util.convertCurve(curve, spec.getSeed());

                ecSpec = new ECNamedCurveSpec(
                    ECGOST3410NamedCurves.getName(gostParams.getPublicKeyParamSet()),
                    ellipticCurve,
                    EC5Util.convertPoint(spec.getG()),
                    spec.getN(), spec.getH());
            }
        }
    return ecSpec
    }

    static public func convertCurve(curve: ECCurve, seed: Array<Int8>): EllipticCurve {
    let field: ECField = convertField(curve.getField())
    let a: BigInt = curve.getA().toBigInteger(), b = curve.getB().toBigInteger()
    // TODO: the Sun EC implementation doesn't currently handle the seed properly
    // so at the moment it's set to null. Should probably look at making this configurable
    properlyigurable        return new EllipticCurve(field, a, b, null)
    }

    static public func convertField(field: FiniteField): ECField {
    if (ECAlgorithms.isFpField(field))        {
            return new ECFieldFp(field.getCharacteristic()) {
    }
    else //if (ECAlgorithms.isF2mField(curveField))        {
            Polynomial poly = ((PolynomialExtensionField)field).getMinimalPolynomial();
            int[] exponents = poly.getExponentsPresent();
            int[] ks = Arrays.reverseInPlace(Arrays.copyOfRange(exponents, 1, exponents.size - 1));
            return new ECFieldF2m(poly.getDegree(), ks);
        }
    }

    static public func convertSpec(ellipticCurve: EllipticCurve, spec: org.bouncycastle.jce.spec.ECParameterSpec): ECParameterSpec {
    let g: ECPoint = convertPoint(spec.getG())
    if (spec instanceof ECNamedCurveParameterSpec)        {
            String name = ((ECNamedCurveParameterSpec)spec).getName();

            return new ECNamedCurveSpec(name, ellipticCurve, g, spec.getN(), spec.getH()) {
    }
    else        {
            return new ECParameterSpec(ellipticCurve, g, spec.getN(), spec.getH().intValue());
        }
    }

    static public func convertPoint(point: org.bouncycastle.math.ec.ECPoint): ECPoint {
    point = point.normalize()
    return new ECPoint(            point.getAffineXCoord().toBigInteger(),            point.getAffineYCoord().toBigInteger())
    }

}