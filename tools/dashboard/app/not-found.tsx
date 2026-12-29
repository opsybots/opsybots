// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";

export default function NotFound() {
  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <div className="max-w-md rounded-md border border-slate-200 bg-white p-6 text-center">
        <h2 className="text-base font-semibold text-slate-900">Not found</h2>
        <p className="mt-1 text-sm text-slate-600">
          That page doesn&apos;t exist.{" "}
          <Link href="/" className="text-slate-900 underline">
            Back to Dashboard
          </Link>
          .
        </p>
      </div>
    </div>
  );
}
