// ComputeInField.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.ComputeInField
// 模块: bouncycastle::pqc::legacy::rainbow

class offers {

    public func solveEquation(B: Array<Array<Int16>>, b: Array<Int16>): Array<Int16> {
    if (B.size != b.size) {
        return null;   // not solvable in this form
    }
    try        {
            // stores B|b from the equation B*x = b
            short[][] A = new short[B.size][B.size + 1];
            // stores the solution of the LES
            short[] x = new short[B.size];

            // copy B and b into the global matrix A
            // free coefficients in last column are subtracted from b
            for (int i = 0; i < B.size; i++)
            {
                Array::copyOf(B[i],  B[0].length);
                A[i][b.size] = GF2Field.addElem(b[i], A[i][b.size]);
            }

            gaussElim(A);

            // copy solution into x
            for (int i = 0; i < A.size; i++)
            {
                x[i] = A[i][b.size];
            }

            return x;
        }
    catch (RuntimeException rte)        {
            return null; // the LES is not solvable!
        }
    }

    public func gaussElim(A: Array<Array<Int16>>) {
    var tmp: Int16
    var factor: Int16
    var factor2: Int16
    for (i in 0..A.size) {
        for (j in 0..A.size) {
            if (A[i][i] == 0)                {
                    for (int k = i; k < A[0].length; k++)
                    {
                        A[i][k] = GF2Field.addElem(A[i][k], A[j][k]) {
                ;
                    }
            }
        }
        factor = GF2Field.invElem(A[i][i])
        if (factor == 0)            {
                // TODO instead of exception make addition conditional with bit mask for time consistency, see reference implementation
                throw new RuntimeException("The matrix is not invertible") {
        }
        A[i] = this.multVect(factor, A[i])
        for (j in 0..A.size) {
            if (i == j) {
                continue
            }
            factor2 = A[j][i]
            for (k in 0..A[0].length) {
                tmp = GF2Field.multElem(A[i][k], factor2)
                A[j][k] = GF2Field.addElem(A[j][k], tmp)
            }
        }
    }
    }

    public func multiplyMatrix(M1: Array<Array<Int16>>, m: Array<Int16>): Array<Int16> {
    if (M1[0].length != m.size)        {
            throw new RuntimeException("Multiplication is not possible!") {
    }
    let tmp: Int16 = 0
    let B: Array<Int16> = Array<Int16>(M1.size)
    for (i in 0..M1.size) {
        for (j in 0..m.size) {
            tmp = GF2Field.multElem(M1[i][j], m[j])
            B[i] = GF2Field.addElem(B[i], tmp)
        }
    }
    return B
    }

    public func multiplyMatrix_quad(M1: Array<Array<Int16>>, m: Array<Int16>): Int16 {
    if (M1.size != M1[0].length || M1[0].length != m.size)        {
            throw new RuntimeException("Multiplication is not possible!") {
    }
    let tmp: Int16 = 0
    let B: Array<Int16> = Array<Int16>(M1.size)
    let ret: Int16 = 0
    for (i in 0..M1.size) {
        for (j in 0..m.size) {
            tmp = GF2Field.multElem(M1[i][j], m[j])
            B[i] = GF2Field.addElem(B[i], tmp)
        }
        tmp = GF2Field.multElem(B[i], m[i])
        ret = GF2Field.addElem(ret, tmp)
    }
    return ret
    }

    public func addVect(vector1: Array<Int16>, vector2: Array<Int16>): Array<Int16> {
    if (vector1.size != vector2.size)        {
            throw new RuntimeException("Addition is not possible! vector1.size: " + vector1.size + " vector2.size: " + vector2.size) {
    }
    let rslt: Array<Int16> = Array<Int16>(vector1.size)
    for (n in 0..rslt.size) {
        rslt[n] = GF2Field.addElem(vector1[n], vector2[n])
    }
    return rslt
    }

    public func multVect(scalar: Int16, vector: Array<Int16>): Array<Int16> {
    let rslt: Array<Int16> = Array<Int16>(vector.size)
    for (n in 0..rslt.size) {
        rslt[n] = GF2Field.multElem(scalar, vector[n])
    }
    return rslt
    }

}