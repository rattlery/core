package hybrid

import (
	"crypto/ed25519"
	"encoding/hex"
	"math/big"
	"slices"
)

const (
	pointLen = 32
	signBit  = 7
	decimal  = 10
)

//nolint:gochecknoglobals // fixed curve constants
var (
	fieldP = mustDecimal(
		"57896044618658097711785492504343953926634992332820282019728792003956564819949",
	)
	orderL = mustDecimal(
		"7237005577332262213973186563042994240857116359379907606001950938285454250989",
	)
	curveD = mustDecimal(
		"37095705934669439343138083508754565189542113879843219016388785533085940283555",
	)
	curve2 = new(big.Int).Lsh(curveD, 1)
	one    = big.NewInt(1)
)

func mustDecimal(text string) *big.Int {
	out, ok := new(big.Int).SetString(text, decimal)
	if !ok {
		panic("bad constant")
	}

	return out
}

//nolint:gochecknoglobals // fixed curve constants
var smallOrder = []string{
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}

type point struct {
	x, y, z, t big.Int
}

type scratch struct {
	aa, bb, cc, dd, ee, ff, gg, hh, left, right big.Int
}

func verifyEd25519(key, message, signature []byte) bool {
	return len(key) == pointLen && validKeyPoint(key) && verifyChecked(key, message, signature)
}

func verifyChecked(key, message, signature []byte) bool {
	return len(signature) == ed25519.SignatureSize &&
		canonicalAndNotSmall(signature[:pointLen]) &&
		ed25519.Verify(key, message, signature)
}

func validKeyPoint(enc []byte) bool {
	if !canonicalAndNotSmall(enc) {
		return false
	}

	var base point

	return decodePoint(&base, enc) && torsionFree(&base)
}

func canonicalAndNotSmall(enc []byte) bool {
	if len(enc) != pointLen {
		return false
	}

	yInt := decodeY(enc)
	if yInt.Cmp(fieldP) >= 0 {
		return false
	}

	minusOne := new(big.Int).Sub(fieldP, one)
	if signOf(enc) == 1 && (yInt.Cmp(one) == 0 || yInt.Cmp(minusOne) == 0) {
		return false
	}

	return !slices.Contains(smallOrder, hex.EncodeToString(enc))
}

func decodeY(enc []byte) *big.Int {
	yBytes := slices.Clone(enc)
	yBytes[pointLen-1] &= 0x7f
	slices.Reverse(yBytes)

	return new(big.Int).SetBytes(yBytes)
}

func signOf(enc []byte) byte {
	return enc[pointLen-1] >> signBit
}

func decodePoint(out *point, enc []byte) bool {
	yInt := decodeY(enc)
	ySq := mulMod(new(big.Int), yInt, yInt)
	num := new(big.Int).Sub(ySq, one)
	den := mulMod(new(big.Int), curveD, ySq)
	den.Add(den, one).Mod(den, fieldP)

	xInt := new(big.Int).ModSqrt(mulMod(num, num, new(big.Int).ModInverse(den, fieldP)), fieldP)
	if xInt == nil {
		return false
	}

	if xInt.Bit(0) != uint(signOf(enc)) {
		xInt.Sub(fieldP, xInt)
	}

	out.x.Set(xInt)
	out.y.Set(yInt)
	out.z.Set(one)
	mulMod(&out.t, xInt, yInt)

	return true
}

func mulMod(dst, left, right *big.Int) *big.Int {
	dst.Mul(left, right)

	return dst.Mod(dst, fieldP)
}

func addMod(dst, left, right *big.Int) {
	dst.Add(left, right)

	if dst.Cmp(fieldP) >= 0 {
		dst.Sub(dst, fieldP)
	}
}

func subMod(dst, left, right *big.Int) {
	dst.Sub(left, right)

	if dst.Sign() < 0 {
		dst.Add(dst, fieldP)
	}
}

func (p *point) isIdentity() bool {
	return p.x.Sign() == 0 && p.y.Cmp(&p.z) == 0
}

func (p *point) add(other *point, tmp *scratch) {
	subMod(&tmp.left, &p.y, &p.x)
	subMod(&tmp.right, &other.y, &other.x)
	mulMod(&tmp.aa, &tmp.left, &tmp.right)
	addMod(&tmp.left, &p.y, &p.x)
	addMod(&tmp.right, &other.y, &other.x)
	mulMod(&tmp.bb, &tmp.left, &tmp.right)
	mulMod(&tmp.left, &p.t, curve2)
	mulMod(&tmp.cc, &tmp.left, &other.t)
	addMod(&tmp.left, &p.z, &p.z)
	mulMod(&tmp.dd, &tmp.left, &other.z)
	subMod(&tmp.ee, &tmp.bb, &tmp.aa)
	subMod(&tmp.ff, &tmp.dd, &tmp.cc)
	addMod(&tmp.gg, &tmp.dd, &tmp.cc)
	addMod(&tmp.hh, &tmp.bb, &tmp.aa)
	mulMod(&p.x, &tmp.ee, &tmp.ff)
	mulMod(&p.y, &tmp.gg, &tmp.hh)
	mulMod(&p.t, &tmp.ee, &tmp.hh)
	mulMod(&p.z, &tmp.ff, &tmp.gg)
}

func torsionFree(base *point) bool {
	var (
		acc point
		tmp scratch
	)

	acc.y.Set(one)
	acc.z.Set(one)

	for i := orderL.BitLen() - 1; i >= 0; i-- {
		acc.add(&acc, &tmp)

		if orderL.Bit(i) == 1 {
			acc.add(base, &tmp)
		}
	}

	return acc.isIdentity()
}
