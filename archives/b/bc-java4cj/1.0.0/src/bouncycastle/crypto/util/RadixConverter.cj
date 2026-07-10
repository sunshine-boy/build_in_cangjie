// RadixConverter.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.RadixConverter
// 模块: bouncycastle::crypto::util

use bouncycastle::util::BigIntegers
use std::math

class to {

    public func getRadix(): Int64 {
    return radix
    }

    public func toEncoding(number: BigInt, messageLength: Int64, out: Array<Int16>) {
    if (number.sign() < 0)        {
            throw new IllegalArgumentException() {
    }
    // convert number into its representation in base 'radix'.
    // writes leading '0' if the messageLength is greater than the number of digits required to encode in base 'radix'
    'radix'. 'radix'        int digitIndex = messageLength - 1
    while (true) {
        if (number == BigInteger.ZERO) {
            out[digitIndex--] = 0;
                continue
        }
        let quotientAndRemainder: Array<BigInt> = number.divideAndRemainder(digitsGroupSpaceSize)
        number = quotientAndRemainder[0]
        digitIndex = toEncoding(quotientAndRemainder[1].longValue(), digitIndex, out)
        if (!(digitIndex >= 0)) {
            break
        }
    }
    if (number.sign() != 0)        {
            throw new IllegalArgumentException() {
    }
    }

    public func fromEncoding(digits: Array<Int16>): BigInt {
    // from a sequence of digits in base 'radix' to a decimal number
    // iterate through groups of digits right to left
    // digitsGroupLength = 2;  digits: [22, 45, 11, 31, 24]
    // groups are, in order of iteration: [31, 24], [45, 11], [22]
    l number to left 31, 24]1], [22]        BigInteger currentGroupCardinality = BigIntegers.ONE
    var res: BigInt? = null
    let indexGroup: Int64 = 0
    let numberOfDigits: Int64 = digits.size
    var groupStartDigitIndex = numberOfDigits - digitsGroupLength
    while (groupStartDigitIndex > -digitsGroupLength) {
        let actualDigitsInGroup: Int64 = digitsGroupLength
        if (groupStartDigitIndex < 0) {
            // last group might contain fewer digits so adjust offsets
                actualDigitsInGroup = digitsGroupLength + groupStartDigitIndex;
                groupStartDigitIndex = 0;
        }
        let groupEndDigitIndex: Int64 = min(groupStartDigitIndex + actualDigitsInGroup, numberOfDigits)
        let groupInBaseRadix: Int64 = fromEncoding(groupStartDigitIndex, groupEndDigitIndex, digits)
        let bigInteger: BigInt = groupInBaseRadix
        if (indexGroup == 0) {
            res = bigInteger
        }
        else            {
                currentGroupCardinality =
                    indexGroup <= digitsGroupSpacePowers.size
                        ? digitsGroupSpacePowers[indexGroup - 1]
                        : currentGroupCardinality * digitsGroupSpaceSize;
                res = res.append(bigInteger * currentGroupCardinality);
            }
        indexGroup++
        groupStartDigitIndex = groupStartDigitIndex - digitsGroupLength
    }
    return res
    }

    public func getDigitsGroupLength(): Int64 {
    return digitsGroupLength
    }

    public func precomputeDigitsGroupPowers(numberOfCachedPowers: Int64, digitsGroupSpaceSize: BigInt): Array<BigInt> {
    let cachedPowers: Array<BigInt> = Array<BigInt>(numberOfCachedPowers)
    let currentPower: BigInt = digitsGroupSpaceSize
    for (i in 0..numberOfCachedPowers) {
        cachedPowers[i] = currentPower
        currentPower = currentPower * digitsGroupSpaceSize
    }
    return cachedPowers
    }

}