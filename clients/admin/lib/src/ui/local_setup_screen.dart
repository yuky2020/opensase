import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../api/admin_api.dart';
import '../api/admin_models.dart';
import '../data/session.dart';
import 'common.dart';
import 'theme.dart';

/// One-time setup screen for a local user: shows the TOTP QR code and secret, and lets the user
/// set a password and confirm their authenticator code (ADR-0061).
class LocalSetupScreen extends ConsumerStatefulWidget {
  const LocalSetupScreen({super.key, this.token});

  final String? token;

  @override
  ConsumerState<LocalSetupScreen> createState() => _LocalSetupScreenState();
}

class _LocalSetupScreenState extends ConsumerState<LocalSetupScreen> {
  final _formKey = GlobalKey<FormState>();
  final _password = TextEditingController();
  final _repeat = TextEditingController();
  final _code = TextEditingController();

  LocalSetupInfo? _info;
  bool _loading = true;
  bool _invalidLink = false;
  bool _done = false;
  bool _busy = false;
  bool _obscurePassword = true;
  bool _obscureRepeat = true;
  String? _submitError;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _load());
  }

  @override
  void dispose() {
    _password.dispose();
    _repeat.dispose();
    _code.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final token = widget.token?.trim() ?? '';
    if (token.isEmpty) {
      if (mounted) {
        setState(() {
          _loading = false;
          _invalidLink = true;
        });
      }
      return;
    }
    try {
      final api = AdminApi(client: ref.read(httpClientProvider), base: ref.read(apiBaseProvider));
      final info = await api.localSetupInfo(token);
      if (!mounted) return;
      setState(() {
        _info = info;
        _loading = false;
      });
    } on Object {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _invalidLink = true;
      });
    }
  }

  Future<void> _submit() async {
    final l = context.l10n;
    setState(() => _submitError = null);
    if (!_formKey.currentState!.validate()) return;
    final token = widget.token?.trim() ?? '';
    if (token.isEmpty) {
      setState(() => _invalidLink = true);
      return;
    }
    setState(() => _busy = true);
    try {
      final api = AdminApi(client: ref.read(httpClientProvider), base: ref.read(apiBaseProvider));
      await api.completeLocalSetup(token, _password.text, _code.text.trim());
      _password.clear();
      _repeat.clear();
      _code.clear();
      if (!mounted) return;
      setState(() {
        _info = null;
        _done = true;
      });
    } on ApiException catch (e) {
      _code.clear();
      if (!mounted) return;
      if (e.status == 404 || e.status == 410) {
        setState(() {
          _info = null;
          _invalidLink = true;
        });
      } else {
        setState(() => _submitError = l.msgError(errorText(e)));
      }
    } on Object catch (e) {
      _code.clear();
      if (mounted) setState(() => _submitError = l.msgError(errorText(e)));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final tt = Theme.of(context).textTheme;
    final scheme = Theme.of(context).colorScheme;

    Widget content;
    if (_loading) {
      content = const Padding(
        padding: EdgeInsets.all(32),
        child: Center(child: CircularProgressIndicator()),
      );
    } else if (_invalidLink) {
      content = Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Icon(Icons.link_off, size: 48, color: scheme.error),
          const SizedBox(height: 16),
          Text(l.localSetupInvalid, key: const Key('local_setup_invalid'), textAlign: TextAlign.center),
        ],
      );
    } else if (_done) {
      content = Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Icon(Icons.check_circle_outline, size: 48, color: context.verdicts.allow),
          const SizedBox(height: 16),
          Text(l.localSetupDone, key: const Key('local_setup_done'), textAlign: TextAlign.center),
          const SizedBox(height: 24),
          FilledButton(
            key: const Key('local_setup_go_login'),
            onPressed: () => context.go('/login'),
            child: Text(l.loginSubmit),
          ),
        ],
      );
    } else {
      final info = _info!;
      content = Form(
        key: _formKey,
        child: AutofillGroup(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Icon(Icons.verified_user_outlined, size: 48, color: scheme.primary),
              const SizedBox(height: 12),
              Text(l.localSetupTitle, style: tt.headlineSmall, textAlign: TextAlign.center),
              const SizedBox(height: 8),
              SelectableText(
                info.email,
                key: const Key('local_setup_email'),
                textAlign: TextAlign.center,
                style: tt.titleMedium,
              ),
              if (info.issuer.isNotEmpty) ...[
                const SizedBox(height: 4),
                Text(
                  info.issuer,
                  textAlign: TextAlign.center,
                  style: tt.bodySmall?.copyWith(color: scheme.onSurfaceVariant),
                ),
              ],
              const SizedBox(height: 20),
              Text(l.localSetupScanHelp, textAlign: TextAlign.center),
              const SizedBox(height: 16),
              Center(
                child: Container(
                  color: Colors.white,
                  padding: const EdgeInsets.all(12),
                  child: QrImageView(key: const Key('local_setup_qr'), data: info.uri, size: 220),
                ),
              ),
              const SizedBox(height: 16),
              Text(l.localSetupManualSecret, style: tt.labelLarge),
              const SizedBox(height: 6),
              Container(
                padding: const EdgeInsets.fromLTRB(12, 4, 4, 4),
                decoration: BoxDecoration(
                  color: scheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Row(
                  children: [
                    Expanded(
                      child: SelectableText(
                        info.secret,
                        key: const Key('local_setup_secret'),
                        style: const TextStyle(fontFamily: 'monospace'),
                      ),
                    ),
                    IconButton(
                      tooltip: l.actionCopy,
                      icon: const Icon(Icons.copy),
                      onPressed: () async {
                        await Clipboard.setData(ClipboardData(text: info.secret));
                        if (context.mounted) showSnack(context, l.msgCopied);
                      },
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 20),
              TextFormField(
                key: const Key('local_setup_password'),
                controller: _password,
                enabled: !_busy,
                obscureText: _obscurePassword,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const [AutofillHints.newPassword],
                decoration: InputDecoration(
                  labelText: l.localFieldPassword,
                  border: const OutlineInputBorder(),
                  suffixIcon: IconButton(
                    tooltip: _obscurePassword ? l.actionShowSecret : l.actionHideSecret,
                    icon: Icon(_obscurePassword ? Icons.visibility : Icons.visibility_off),
                    onPressed: () => setState(() => _obscurePassword = !_obscurePassword),
                  ),
                ),
                validator: (v) {
                  final len = (v ?? '').runes.length;
                  if (len < 12 || len > 128) return l.localSetupPasswordLength;
                  return null;
                },
              ),
              const SizedBox(height: 12),
              TextFormField(
                key: const Key('local_setup_repeat'),
                controller: _repeat,
                enabled: !_busy,
                obscureText: _obscureRepeat,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const [AutofillHints.newPassword],
                decoration: InputDecoration(
                  labelText: l.localFieldRepeatPassword,
                  border: const OutlineInputBorder(),
                  suffixIcon: IconButton(
                    tooltip: _obscureRepeat ? l.actionShowSecret : l.actionHideSecret,
                    icon: Icon(_obscureRepeat ? Icons.visibility : Icons.visibility_off),
                    onPressed: () => setState(() => _obscureRepeat = !_obscureRepeat),
                  ),
                ),
                validator: (v) {
                  if ((v ?? '') != _password.text) return l.localSetupPasswordMismatch;
                  return null;
                },
              ),
              const SizedBox(height: 12),
              TextFormField(
                key: const Key('local_setup_code'),
                controller: _code,
                enabled: !_busy,
                keyboardType: TextInputType.number,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const [AutofillHints.oneTimeCode],
                inputFormatters: [FilteringTextInputFormatter.digitsOnly, LengthLimitingTextInputFormatter(6)],
                decoration: InputDecoration(labelText: l.localFieldCode, border: const OutlineInputBorder()),
                validator: (v) {
                  if (!RegExp(r'^\d{6}$').hasMatch((v ?? '').trim())) return l.localSetupCodeInvalid;
                  return null;
                },
                onFieldSubmitted: (_) => _busy ? null : _submit(),
              ),
              if (_submitError != null) ...[
                const SizedBox(height: 8),
                Text(
                  _submitError!,
                  key: const Key('local_setup_error'),
                  style: TextStyle(color: scheme.error),
                ),
              ],
              const SizedBox(height: 20),
              FilledButton(
                key: const Key('local_setup_submit'),
                onPressed: _busy ? null : _submit,
                child: _busy
                    ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2))
                    : Text(l.localSetupSubmit),
              ),
            ],
          ),
        ),
      );
    }

    return Scaffold(
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 480),
            child: Card(
              child: Padding(padding: const EdgeInsets.all(24), child: content),
            ),
          ),
        ),
      ),
    );
  }
}
