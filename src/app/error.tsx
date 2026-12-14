"use client";

export default function ErrorBoundary({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="min-h-screen flex items-center justify-center p-6 bg-[#090d16] text-slate-100">
      <div className="max-w-md w-full rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h1 className="text-lg font-semibold text-rose-400">Something went wrong</h1>
        <p className="text-sm text-slate-300">
          {error?.message || "An unexpected UI error occurred. Your data remains safe."}
        </p>
        <button
          type="button"
          onClick={reset}
          className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-medium text-white cursor-pointer"
        >
          Recover Dashboard
        </button>
      </div>
    </div>
  );
}
