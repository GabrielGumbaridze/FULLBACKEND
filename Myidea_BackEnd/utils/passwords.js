const { scrypt: scryptCallback, timingSafeEqual } = require("node:crypto");
const { promisify } = require("node:util");

const scrypt = promisify(scryptCallback);

async function verifyLegacyPassword(password, storedHash) {
	if (typeof password !== "string" || typeof storedHash !== "string") return false;
	const [algorithm, salt, hashHex] = storedHash.split("$");
	if (algorithm !== "scrypt" || !salt || !/^[\da-f]{128}$/i.test(hashHex || "")) return false;

	const expected = Buffer.from(hashHex, "hex");
	const actual = await scrypt(password, salt, expected.length);
	return actual.length === expected.length && timingSafeEqual(actual, expected);
}

module.exports = { verifyLegacyPassword };
