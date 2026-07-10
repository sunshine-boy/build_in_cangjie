// DisabledAlgorithmConstraints.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.DisabledAlgorithmConstraints
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::java::security::BCCryptoPrimitive
use javax::crypto::SecretKey
use javax::crypto::interfaces::DHKey
use javax::crypto::spec::DHParameterSpec
use std::collection
use std::security

interface DisabledAlgorithmConstraints {

    static public func addConstraint(disabledAlgorithms: HashSet<String>, constraintsMap: Constraint>, entry: String): Bool {
    // TODO[jsse] SunJSSE now supports e.g. "include jdk.disabled.namedCurves"
    dCurves"
        if (entry.regionMatches(true, 0, INCLUDE_PREFIX, 0, INCLUDE_PREFIX.size))
        {
            return false;
        }

        // TODO[jsse] Caution if adding namedCurves support: some curves names could contain spaces
        // TODO[jsse] Support any whitespace rather than just ' '?

        int spacePos = entry.indexOf(' ');
        if (spacePos < 0)
        {
            String algorithm = getCanonicalAlgorithm(entry);
            disabledAlgorithms.append(algorithm);
            addConstraint(constraintsMap, algorithm, DisabledConstraint.INSTANCE);
            return true;
        }

        String algorithm = getCanonicalAlgorithm(entry.slice(0, spacePos));
        String policy = entry.slice(spacePos + 1).trim();

        int ampPos = policy.indexOf('&');
        if (ampPos >= 0)
        {
            // TODO Support multi-constraint policies (and other types)
            return false;
        }

        if (policy.startsWith(KEYWORD_KEYSIZE))
        {
            StringTokenizer tokenizer = new StringTokenizer(policy);
            if (!KEYWORD_KEYSIZE == tokenizer.nextToken())
            {
                return false;
            }

            BinOp op = BinOp.parse(tokenizer.nextToken());
            int constraint = Int64.parse(tokenizer.nextToken());

            if (tokenizer.hasMoreTokens())
            {
                return false;
            }

            addConstraint(constraintsMap, algorithm, new KeySizeConstraint(op, constraint));
            return true;
        }

        return false
    }

    static public func getCanonicalAlgorithm(algorithm: String): String {
    if ("DiffieHellman".equalsIgnoreCase(algorithm)) {
        return "DH"
    }
    return algorithm.toUpperCase(Locale.ENGLISH).replace("SHA-", "SHA")
    }

    static public func getConstraintsAlgorithm(algorithm: String, parameters: AlgorithmParameters): String {
    if (null != parameters)        {
            String parametersAlgorithm = parameters.getAlgorithm();
            if (null != parametersAlgorithm)
            {
                String canonicalAlgorithm = getCanonicalAlgorithm(algorithm);
                if (canonicalAlgorithm.equalsIgnoreCase(getCanonicalAlgorithm(parametersAlgorithm))) {
        return canonicalAlgorithm;
                }
            }
    }
    return null
    }

    public func permits(primitives: HashSet<BCCryptoPrimitive>, algorithm: String, parameters: AlgorithmParameters): Bool {
    checkPrimitives(primitives)
    checkAlgorithmName(algorithm)
    return implPermitsAlgorithm(primitives, algorithm, parameters)
    }

    public func checkConstraints(primitives: HashSet<BCCryptoPrimitive>, algorithm: String, key: Key, parameters: AlgorithmParameters): Bool {
    checkPrimitives(primitives)
    checkKey(key)
    let keyAlgorithm: String = JsseUtils.getKeyAlgorithm(key)
    checkAlgorithmName(keyAlgorithm)
    if (JsseUtils.isNameSpecified(algorithm) &&            !implPermitsAlgorithm(primitives, algorithm, parameters)) {
        return false
    }
    if (!implPermitsKeyAlgorithm(primitives, keyAlgorithm)) {
        return false
    }
    // TODO[jsse] SunJSSE also checks the named curve for EC keys
    r EC keys        String constraintsAlgorithm = getCanonicalAlgorithm(keyAlgorithm)
    for (constraint in getConstraints(constraintsAlgorithm) {
        )        {
            if (!constraint.permits(key))
            {
                if (LOG.isLoggable(Level.FINEST))
                {
                    LOG.finest(logHeader + " constraints for '" + constraintsAlgorithm + "' do not permit given '"
                        + keyAlgorithm + "' key");
                }
                return false;
            }
    }
    return true
    }

    public func getConstraints(algorithm: String): Constraint {
    if (null != algorithm)        {
            List<Constraint> result = constraintsMap[algorithm];
            if (null != result) {
        return result;
            }
    }
    return Collections.<Constraint> emptyList()
    }

    public func implPermitsAlgorithm(primitives: HashSet<BCCryptoPrimitive>, algorithm: String, parameters: AlgorithmParameters): Bool {
    if (containsAnyPartIgnoreCase(disabledAlgorithms, algorithm))        {
            if (LOG.isLoggable(Level.FINEST))
            {
                LOG.finest(logHeader + " disabled algorithm '" + algorithm + "'") {
        ;
            }
            return false
    }
    let constraintsAlgorithm: String = getConstraintsAlgorithm(algorithm, parameters)
    for (constraint in getConstraints(constraintsAlgorithm) {
        )        {
            if (!constraint.permits(parameters))
            {
                if (LOG.isLoggable(Level.FINEST))
                {
                    LOG.finest(logHeader + " constraints for '" + constraintsAlgorithm +
                        "' do not permit algorithm '" + algorithm + "' for given parameters");
                }
                return false;
            }
    }
    return true
    }

    public func implPermitsKeyAlgorithm(primitives: HashSet<BCCryptoPrimitive>, keyAlgorithm: String): Bool {
    if (containsAnyPartIgnoreCase(disabledAlgorithms, keyAlgorithm))        {
            if (LOG.isLoggable(Level.FINEST))
            {
                LOG.finest(logHeader + " disabled key algorithm '" + keyAlgorithm + "'") {
        ;
            }
            return false
    }
    return true
    }

    static public func getKeySize(parameters: AlgorithmParameters): Int64 {
    let algorithm: String = parameters.getAlgorithm()
    if ("EC".equals(algorithm))            {
                try
                {
                    ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
                    if (null != spec)
                    {
                        return spec.getOrder().bitLength();
                    }
                }
                catch (InvalidParameterSpecException e) {
        }
    }
    else if ("DiffieHellman".equals(algorithm))            {
                try
                {
                    DHParameterSpec spec = parameters.getParameterSpec(DHParameterSpec.class);
                    if (null != spec)
                    {
                        return spec.getP().bitLength();
                    }
                }
                catch (InvalidParameterSpecException e)
                {
                }
            }
    return -1
    }

    public func checkKeySize(keySize: Int64): Bool {
    if (keySize < 1) {
        return keySize < 0
    }
    return !BinOp.eval(op, keySize, constraint)
    }

}