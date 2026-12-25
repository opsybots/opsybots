CREATE TABLE "installed_licenses" (
	"id" text PRIMARY KEY NOT NULL,
	"text" text NOT NULL,
	"source" text NOT NULL,
	"installed_by" uuid,
	"installed_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "installed_licenses_source_check" CHECK ("installed_licenses"."source" in ('settings', 'stack'))
);
