import { Hono } from "hono";
import { success } from "zod";

type createAuthControllerConfig<
	User extends {},
	Login extends keyof User,
	SignUpInput extends {},
> = {
	url: string;
	requireEmailVerification: boolean;
	sendOnSignUp?: boolean;
	sendOnSignIn?: boolean;
	findByLogin(login: Login): Promise<User | null>;
	create(input: SignUpInput): Promise<User>;
	isEmailVerified(email: string): Promise<boolean>;
	hashPassword(password: string): Promise<string>;
	sendVerificationEMail(user: User, url: string, token: string): Promise<void>;
	sendResetPassword(user: User, url: string, token: string): Promise<void>;
};

export const createAuthController = ({}: createAuthControllerConfig) => {
	return new Hono()
		.post("sign-in", (c) => {
			return c.json({ success: true }, 200);
		})
		.post("sign-up", (c) => {
			return c.json({ success: true }, 200);
		})
		.post("validate-email", (c) => {
			return c.json({ success: true }, 200);
		})
		.post("sign-out", (c) => {
			return c.json({ success: true }, 200);
		})
		.get("is-auth", (c) => {
			return c.json({ success: true }, 200);
		});
};
