DROP TABLE "invitations";
--> statement-breakpoint
DROP TABLE "legal_acceptances";
--> statement-breakpoint
DROP TABLE "operator_actions";
--> statement-breakpoint
DROP TABLE "signup_attempts";
--> statement-breakpoint
DROP TABLE "subscriptions";
--> statement-breakpoint
DROP TABLE "support_requests";
--> statement-breakpoint
ALTER TABLE "connected_accounts" DROP COLUMN "template_managed";
--> statement-breakpoint
ALTER TABLE "tenants" DROP COLUMN "status";
--> statement-breakpoint
ALTER TABLE "tenants" DROP COLUMN "demo_expires_at";
--> statement-breakpoint
ALTER TABLE "tenants" DROP COLUMN "wind_down_notified_at";
