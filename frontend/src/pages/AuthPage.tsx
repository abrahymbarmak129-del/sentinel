import { useState } from 'react';
import { Shield, Mail, Lock, ArrowRight, AlertCircle } from 'lucide-react';
import { useAuth } from '@/context/AuthContext';
import { Logo } from '@/components/Logo';

export function AuthPage() {
  const { signIn } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    // Sign-in only. Accounts are provisioned by the operator: an open sign-up form on a
    // console that can read the whole security dataset is a hole, not a convenience.
    const { error } = await signIn(email, password);
    if (error) setError(error);
    setLoading(false);
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="flex flex-col items-center mb-8">
          <Logo size={48} />
        </div>

        <div className="card card-glow p-8 scan-line">
          <div className="mb-6">
            <h1 className="text-2xl font-bold text-[#e6edf5]">Operator sign-in</h1>
            <p className="text-sm text-[#8b9bb4] mt-1">
              Sentinel is a closed console. Sign in with the operator account to see live
              security data.
            </p>
          </div>

          {error && (
            <div className="mb-4 flex items-start gap-2 rounded-lg bg-error/10 border border-error/30 p-3 animate-fade-in">
              <AlertCircle size={16} className="text-error flex-shrink-0 mt-0.5" />
              <p className="text-sm text-error">{error}</p>
            </div>
          )}

          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">Email</label>
              <div className="relative">
                <Mail size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#5a6a82]" />
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@sentinel.security"
                  className="input-field pl-10"
                  required
                />
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">Password</label>
              <div className="relative">
                <Lock size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#5a6a82]" />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="input-field pl-10"
                  required
                />
              </div>
            </div>

            <button type="submit" disabled={loading} className="btn-primary mt-2">
              {loading ? (
                <span className="w-4 h-4 border-2 border-[#001018] border-t-transparent rounded-full animate-spin" />
              ) : (
                <>
                  Sign in
                  <ArrowRight size={16} />
                </>
              )}
            </button>
          </form>

          <div className="mt-6 flex items-center justify-center gap-2 text-xs text-[#5a6a82]">
            <Lock size={12} />
            <span>Access is logged. Repeated failed attempts are rate limited.</span>
          </div>
        </div>

        <div className="mt-6 flex items-center justify-center gap-2 text-xs text-[#5a6a82]">
          <Shield size={12} />
          <span>AI-Powered Integrated Cybersecurity & Physical Security System</span>
        </div>
      </div>
    </div>
  );
}
