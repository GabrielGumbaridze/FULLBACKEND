// Login tests for FullBack bcrypt hashes and legacy Site Back-End scrypt hashes.
process.env.JWT_SECRET = "test-secret";

const express = require("express");
const bcrypt = require("bcryptjs");
const { scrypt: scryptCallback } = require("node:crypto");
const { promisify } = require("node:util");
const mongoose = require("mongoose");
const User = require("../models/User");
const authRoutes = require("../routes/auth");

const scrypt = promisify(scryptCallback);

async function legacyHash(password) {
	const salt = "site-backend-test-salt";
	const hash = await scrypt(password, salt, 64);
	return `scrypt$${salt}$${hash.toString("hex")}`;
}

let pass = 0;
let fail = 0;
function check(name, condition, extra) {
	if (condition) {
		pass++;
		console.log("PASS", name);
	} else {
		fail++;
		console.log("FAIL", name, extra || "");
	}
}

(async () => {
	const app = express();
	app.use(express.json(), authRoutes);
	const server = app.listen(0);
	const base = `http://localhost:${server.address().port}`;

	try {
		const user = {
			_id: new mongoose.Types.ObjectId(),
			email: "legacy@example.com",
			password: await legacyHash("correct-password"),
			passwordHash: undefined,
			role: "customer",
			isBlocked: false,
		};
		let updates = 0;
		User.findOne = (filter) => ({
			select: async (fields) => {
				check("login selects legacy password explicitly", fields === "+password");
				return filter.email === user.email ? user : null;
			},
		});
		User.updateOne = async (filter, update) => {
			if (String(filter._id) === String(user._id)) {
				user.passwordHash = update.$set.passwordHash;
				updates++;
			}
			return { matchedCount: 1 };
		};

		const legacyLogin = await fetch(`${base}/login`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email: user.email, password: "correct-password" }),
		});
		const legacyResult = await legacyLogin.json();
		check("legacy scrypt login succeeds", legacyLogin.status === 200 && Boolean(legacyResult.accessToken));
		check("legacy password is upgraded to bcrypt once", updates === 1 && await bcrypt.compare("correct-password", user.passwordHash));
		check("legacy hash remains for the old service", user.password.startsWith("scrypt$"));

		const upgradedLogin = await fetch(`${base}/login`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email: user.email, password: "correct-password" }),
		});
		check("upgraded bcrypt login succeeds", upgradedLogin.status === 200);
		check("upgraded login does not rehash again", updates === 1);

		const wrongPassword = await fetch(`${base}/login`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email: user.email, password: "wrong-password" }),
		});
		check("wrong password returns 401", wrongPassword.status === 401);

		user.passwordHash = undefined;
		user.password = undefined;
		const missingHash = await fetch(`${base}/login`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email: user.email, password: "anything" }),
		});
		check("missing password hash returns 401 instead of a server error", missingHash.status === 401);
	} finally {
		server.close();
	}

	console.log(`\n${pass} passed, ${fail} failed`);
	process.exit(fail ? 1 : 0);
})().catch((error) => {
	console.error(error);
	process.exit(1);
});
