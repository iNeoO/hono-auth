import { Hono } from "hono";
import { deleteCookie, getSignedCookie, setSignedCookie } from "hono/cookie";
import { validator } from "hono-openapi";
import type { ZodAny, z } from "zod";

type CreateAuthControllerConfig<
	EmailField extends string,
	PasswordField extends string,
	UserIdField extends string,
	User extends Record<EmailField | PasswordField | UserIdField, string>,
	SerializedUser,
	ZodSignIn extends ZodAny,
	SignInPasswordField extends keyof z.infer<ZodSignIn>,
	ZodCreateUser extends ZodAny,
	ZodResetPasswordRequest extends ZodAny,
	ZodResetPassword extends ZodAny,
	ResetPasswordTokenField extends keyof z.infer<ZodResetPassword>,
> = {
	url: string;
	emailVerificationUrl?: string;
	resetPasswordUrl?: string;
	requireEmailVerification: boolean;
	sendOnSignUp?: boolean;
	sendOnSignIn?: boolean;
	createUserSchema: ZodCreateUser;
	signInSchema: ZodSignIn;
	resetPasswordRequestSchema: ZodResetPasswordRequest;
	resetPasswordSchema: ZodResetPassword;
	emailField: EmailField;
	passwordField: PasswordField;
	userIdField: UserIdField;
	passwordFallback: User[PasswordField];
	signInPasswordField: SignInPasswordField;
	resetPasswordTokenField: ResetPasswordTokenField;
	authCookieName: string;
	authSecret: string;
	refreshCookieName: string;
	comparePassword(
		inputPassword: z.infer<ZodSignIn>[SignInPasswordField],
		userPassword: User[PasswordField],
	): Promise<boolean>;
	serializeUser(user: User): SerializedUser;
	findUser(input: z.infer<ZodSignIn>): Promise<User | null>;
	create(input: z.infer<ZodCreateUser>): Promise<User>;
	findUserForResetPassword(
		input: z.infer<ZodResetPasswordRequest>,
	): Promise<User | null>;
	createSession(input: User): Promise<{ sessionId: string; maxAge: number }>;
	deleteSession(sessionId: string): Promise<void>;
	deleteUserSessions(user: User): Promise<void>;
	findUserById(userId: User[UserIdField]): Promise<User | null>;
	findUserBySession(sessionId: string): Promise<User | null>;
	isUserAlreadySigned(input: z.infer<ZodCreateUser>): Promise<boolean>;
	isEmailVerified(email: User[EmailField]): Promise<boolean>;
	createEmailVerificationToken(user: User): Promise<string>;
	validateEmail(token: string): Promise<User | null>;
	createResetPasswordToken(user: User): Promise<string>;
	validateResetPasswordToken(
		token: z.infer<ZodResetPassword>[ResetPasswordTokenField],
	): Promise<User | null>;
	resetPassword(user: User, input: z.infer<ZodResetPassword>): Promise<void>;
	sendVerificationEmail(user: User, url: string, token: string): Promise<void>;
	sendResetPassword(user: User, url: string, token: string): Promise<void>;
};

const withSearchParam = (url: string, key: string, value: string) => {
	const redirectUrl = new URL(url);
	redirectUrl.searchParams.set(key, value);
	return redirectUrl.toString();
};

export const createAuthController = <
	EmailField extends string,
	PasswordField extends string,
	UserIdField extends string,
	User extends Record<EmailField | PasswordField | UserIdField, string>,
	SerializedUser,
	ZodSignIn extends ZodAny,
	SignInPasswordField extends keyof z.infer<ZodSignIn>,
	ZodCreateUser extends ZodAny,
	ZodResetPasswordRequest extends ZodAny,
	ZodResetPassword extends ZodAny,
	ResetPasswordTokenField extends keyof z.infer<ZodResetPassword>,
>({
	url,
	emailVerificationUrl,
	resetPasswordUrl,
	requireEmailVerification,
	sendOnSignUp,
	sendOnSignIn,
	signInPasswordField,
	signInSchema,
	emailField,
	userIdField,
	passwordField,
	resetPasswordRequestSchema,
	resetPasswordSchema,
	passwordFallback,
	createUserSchema,
	authCookieName,
	refreshCookieName,
	authSecret,
	resetPasswordTokenField,
	findUser,
	findUserForResetPassword,
	findUserById,
	findUserBySession,
	create,
	createSession,
	deleteSession,
	deleteUserSessions,
	isUserAlreadySigned,
	isEmailVerified,
	comparePassword,
	serializeUser,
	createEmailVerificationToken,
	validateEmail,
	createResetPasswordToken,
	validateResetPasswordToken,
	resetPassword,
	sendVerificationEmail,
	sendResetPassword,
}: CreateAuthControllerConfig<
	EmailField,
	PasswordField,
	UserIdField,
	User,
	SerializedUser,
	ZodSignIn,
	SignInPasswordField,
	ZodCreateUser,
	ZodResetPasswordRequest,
	ZodResetPassword,
	ResetPasswordTokenField
>) => {
	const buildEmailVerificationUrl = (token: string) =>
		withSearchParam(emailVerificationUrl ?? url, "token", token);
	const buildResetPasswordUrl = (token: string) =>
		withSearchParam(resetPasswordUrl ?? url, "token", token);
	const deleteAuthCookies = (c: Parameters<typeof deleteCookie>[0]) => {
		deleteCookie(c, authCookieName, {
			path: "/",
			httpOnly: true,
			secure: true,
			sameSite: "Lax",
		});
		deleteCookie(c, refreshCookieName, {
			path: "/",
			httpOnly: true,
			secure: true,
			sameSite: "Lax",
		});
	};

	return new Hono()
		.post("sign-in", validator("json", signInSchema), async (c) => {
			const payload = c.req.valid("json");
			const user = await findUser(payload);
			const password = payload[signInPasswordField];
			const userPassword = user ? user[passwordField] : passwordFallback;
			const result = await comparePassword(password, userPassword);
			if (!user || !result) {
				return c.json(
					{
						success: false,
						user: null,
						code: "WRONG_CREDENTIALS",
						message: "Wrong credentials",
					},
					401,
				);
			}
			if (requireEmailVerification) {
				const isVerified = await isEmailVerified(user[emailField]);
				if (!isVerified) {
					if (sendOnSignIn) {
						const token = await createEmailVerificationToken(user);
						await sendVerificationEmail(
							user,
							buildEmailVerificationUrl(token),
							token,
						);
					}

					return c.json(
						{
							success: false,
							user: null,
							code: "EMAIL_NOT_VERIFIED",
							message: "Email not verified",
						},
						403,
					);
				}
			}

			await setSignedCookie(c, authCookieName, user[userIdField], authSecret, {
				path: "/",
				secure: true,
				httpOnly: true,
				sameSite: "Lax",
				maxAge: 900,
			});

			const { sessionId, maxAge } = await createSession(user);
			await setSignedCookie(c, refreshCookieName, sessionId, authSecret, {
				path: "/",
				sameSite: "Lax",
				httpOnly: true,
				secure: true,
				maxAge,
			});

			return c.json({ success: true, user: serializeUser(user) }, 200);
		})
		.post("sign-up", validator("json", createUserSchema), async (c) => {
			const payload = c.req.valid("json");
			const result = await isUserAlreadySigned(payload);
			if (result) {
				return c.json(
					{
						success: false,
						user: null,
						code: "USER_ALREADY_EXISTS",
						message: "User already exists",
					},
					409,
				);
			}
			const user = await create(payload);

			if (requireEmailVerification || sendOnSignUp) {
				const token = await createEmailVerificationToken(user);
				await sendVerificationEmail(
					user,
					buildEmailVerificationUrl(token),
					token,
				);
			}

			return c.json({ success: true, user: serializeUser(user) }, 201);
		})
		.get("validate-email", async (c) => {
			const token = c.req.query("token");
			if (!token) {
				return c.redirect(
					withSearchParam(url, "error", "INVALID_VERIFICATION_TOKEN"),
				);
			}

			const user = await validateEmail(token);
			if (!user) {
				return c.redirect(
					withSearchParam(url, "error", "INVALID_VERIFICATION_TOKEN"),
				);
			}

			return c.redirect(withSearchParam(url, "emailVerified", "true"));
		})
		.post(
			"send-reset-password",
			validator("json", resetPasswordRequestSchema),
			async (c) => {
				const payload = c.req.valid("json");
				const user = await findUserForResetPassword(payload);

				if (user) {
					const token = await createResetPasswordToken(user);
					await sendResetPassword(user, buildResetPasswordUrl(token), token);
				}

				return c.json({ success: true, user: null }, 200);
			},
		)
		.post(
			"reset-password",
			validator("json", resetPasswordSchema),
			async (c) => {
				const payload = c.req.valid("json");
				const token = payload[resetPasswordTokenField];
				const user = await validateResetPasswordToken(token);

				if (!user) {
					return c.json(
						{
							success: false,
							user: null,
							code: "INVALID_RESET_PASSWORD_TOKEN",
							message: "Invalid reset password token",
						},
						400,
					);
				}

				await resetPassword(user, payload);
				await deleteUserSessions(user);

				return c.json({ success: true, user: null }, 200);
			},
		)
		.post("sign-out", async (c) => {
			const sessionId = await getSignedCookie(c, authSecret, refreshCookieName);
			if (sessionId) {
				await deleteSession(sessionId);
			}

			deleteAuthCookies(c);

			return c.json({ success: true, user: null }, 200);
		})
		.get("is-auth", async (c) => {
			const userId = await getSignedCookie(c, authSecret, authCookieName);
			let user: User | null = null;
			let shouldRefreshAuthCookie = false;
			let sessionId: string | false | undefined;

			if (userId) {
				user = await findUserById(userId as User[UserIdField]);
			}

			if (!user) {
				sessionId = await getSignedCookie(c, authSecret, refreshCookieName);
				if (sessionId) {
					user = await findUserBySession(sessionId);
					shouldRefreshAuthCookie = !!user;
				}
			}

			if (!user) {
				if (sessionId) {
					await deleteSession(sessionId);
				}
				deleteAuthCookies(c);
				return c.json({ success: false, user: null }, 401);
			}

			if (shouldRefreshAuthCookie) {
				await setSignedCookie(
					c,
					authCookieName,
					user[userIdField],
					authSecret,
					{
						path: "/",
						secure: true,
						httpOnly: true,
						sameSite: "Lax",
						maxAge: 900,
					},
				);
			}

			return c.json({ success: true, user: serializeUser(user) }, 200);
		});
};
