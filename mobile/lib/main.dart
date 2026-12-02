import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:file_picker/file_picker.dart';

void main() => runApp(const DataVaultMobileApp());

class DataVaultMobileApp extends StatelessWidget {
  const DataVaultMobileApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'DATAVAULT AI',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        colorSchemeSeed: const Color(0xFF0F3D5E),
        scaffoldBackgroundColor: const Color(0xFFF8FAFC),
      ),
      home: const LoginScreen(),
    );
  }
}

class ApiClient {
  static const String baseUrl = 'http://10.0.2.2:8000'; // Android emulator -> localhost
  static String? token;

  static Map<String, String> get headers => {
        if (token != null) 'Authorization': 'Bearer $token',
      };
}

// 1. Mobile Login Screen
class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key});
  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _emailCtrl = TextEditingController(text: 'user@amanahsme.my');
  final _passCtrl = TextEditingController(text: 'User@1234!');
  bool _loading = false;
  String? _error;

  Future<void> _login() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final res = await http.post(
        Uri.parse('${ApiClient.baseUrl}/api/auth/login'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({'email': _emailCtrl.text.trim(), 'password': _passCtrl.text}),
      );
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body);
        ApiClient.token = data['access_token'];
        if (!mounted) return;
        Navigator.pushReplacement(
          context,
          MaterialPageRoute(builder: (_) => const RiskDashboardScreen()),
        );
      } else {
        setState(() => _error = jsonDecode(res.body)['detail'] ?? 'Login failed');
      }
    } catch (e) {
      setState(() => _error = 'Connection error: $e');
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Icon(Icons.shield_outlined, size: 56, color: Color(0xFF0F3D5E)),
              const SizedBox(height: 12),
              const Text('DATAVAULT AI', textAlign: TextAlign.center, style: TextStyle(fontSize: 26, fontWeight: FontWeight.bold)),
              const Text('Before You Share, Scan with DATAVAULT AI.', textAlign: TextAlign.center, style: TextStyle(color: Colors.black54)),
              const SizedBox(height: 28),
              if (_error != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: Text(_error!, style: const TextStyle(color: Colors.red)),
                ),
              TextField(controller: _emailCtrl, decoration: const InputDecoration(labelText: 'Work Email', border: OutlineInputBorder())),
              const SizedBox(height: 14),
              TextField(controller: _passCtrl, obscureText: true, decoration: const InputDecoration(labelText: 'Password', border: OutlineInputBorder())),
              const SizedBox(height: 20),
              FilledButton(
                onPressed: _loading ? null : _login,
                child: Text(_loading ? 'Authenticating...' : 'Sign In Securely'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

// 2. Mobile Risk Dashboard Screen
class RiskDashboardScreen extends StatefulWidget {
  const RiskDashboardScreen({super.key});
  @override
  State<RiskDashboardScreen> createState() => _RiskDashboardScreenState();
}

class _RiskDashboardScreenState extends State<RiskDashboardScreen> {
  Map<String, dynamic>? _dashboard;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final res = await http.get(Uri.parse('${ApiClient.baseUrl}/api/dashboard'), headers: ApiClient.headers);
    if (res.statusCode == 200 && mounted) {
      setState(() => _dashboard = jsonDecode(res.body));
    }
  }

  @override
  Widget build(BuildContext context) {
    final kpis = _dashboard?['kpis'] ?? {};
    final recent = (_dashboard?['recent_scans'] as List?) ?? [];

    return Scaffold(
      appBar: AppBar(title: const Text('Risk Dashboard')),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () async {
          await Navigator.push(context, MaterialPageRoute(builder: (_) => const UploadDocumentScreen()));
          _load();
        },
        icon: const Icon(Icons.upload_file),
        label: const Text('Scan Document'),
      ),
      body: RefreshIndicator(
        onRefresh: _load,
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              child: ListTile(
                title: const Text('Documents Scanned'),
                trailing: Text('${kpis['total_documents_scanned'] ?? 0}', style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold)),
              ),
            ),
            Card(
              child: ListTile(
                title: const Text('High-Risk Documents'),
                trailing: Text('${kpis['high_risk_documents'] ?? 0}', style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: Colors.red)),
              ),
            ),
            const SizedBox(height: 16),
            const Text('Recent Scans', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            ...recent.map((s) => Card(
                  child: ListTile(
                    title: Text(s['file_name'] ?? ''),
                    subtitle: Text('Risk: ${s['risk_level']} (${s['risk_score']}/100) • ${s['total_detected']} items'),
                    trailing: const Icon(Icons.chevron_right),
                    onTap: () => Navigator.push(
                      context,
                      MaterialPageRoute(builder: (_) => ScanResultScreen(scanId: s['scan_id'])),
                    ),
                  ),
                )),
          ],
        ),
      ),
    );
  }
}

// 3. Mobile Upload Document Screen
class UploadDocumentScreen extends StatefulWidget {
  const UploadDocumentScreen({super.key});
  @override
  State<UploadDocumentScreen> createState() => _UploadDocumentScreenState();
}

class _UploadDocumentScreenState extends State<UploadDocumentScreen> {
  bool _busy = false;
  String _status = 'Select a PDF, DOCX, JPG, or PNG file to scan.';

  Future<void> _pickAndScan() async {
    final result = await FilePicker.platform.pickFiles(type: FileType.custom, allowedExtensions: ['pdf', 'docx', 'jpg', 'jpeg', 'png']);
    if (result == null || result.files.single.path == null) return;

    setState(() {
      _busy = true;
      _status = 'Encrypting & uploading...';
    });
    try {
      final req = http.MultipartRequest('POST', Uri.parse('${ApiClient.baseUrl}/api/documents/upload'));
      req.headers.addAll(ApiClient.headers);
      req.files.add(await http.MultipartFile.fromPath('file', result.files.single.path!));
      final uploadRes = await req.send();
      final uploadBody = jsonDecode(await uploadRes.stream.bytesToString());
      final docId = uploadBody['document_id'];

      setState(() => _status = 'Running AI Privacy Scan...');
      final scanRes = await http.post(Uri.parse('${ApiClient.baseUrl}/api/documents/$docId/scan'), headers: ApiClient.headers);
      final scanBody = jsonDecode(scanRes.body);
      if (!mounted) return;
      Navigator.pushReplacement(context, MaterialPageRoute(builder: (_) => ScanResultScreen(scanId: scanBody['scan_id'])));
    } catch (e) {
      setState(() => _status = 'Error: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Upload Document')),
      body: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              const Icon(Icons.cloud_upload_outlined, size: 64, color: Color(0xFF0284C7)),
              const SizedBox(height: 16),
              Text(_status, textAlign: TextAlign.center),
              const SizedBox(height: 24),
              FilledButton.icon(
                onPressed: _busy ? null : _pickAndScan,
                icon: const Icon(Icons.document_scanner),
                label: Text(_busy ? 'Processing...' : 'Pick File & Run AI Scan'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

// 4. Mobile Scan Result Screen
class ScanResultScreen extends StatefulWidget {
  final int scanId;
  const ScanResultScreen({super.key, required this.scanId});
  @override
  State<ScanResultScreen> createState() => _ScanResultScreenState();
}

class _ScanResultScreenState extends State<ScanResultScreen> {
  Map<String, dynamic>? _scan;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final res = await http.get(Uri.parse('${ApiClient.baseUrl}/api/scans/${widget.scanId}'), headers: ApiClient.headers);
    if (res.statusCode == 200 && mounted) {
      setState(() => _scan = jsonDecode(res.body));
    }
  }

  @override
  Widget build(BuildContext context) {
    final detections = (_scan?['detections'] as List?) ?? [];
    return Scaffold(
      appBar: AppBar(title: const Text('Scan Result')),
      body: _scan == null
          ? const Center(child: CircularProgressIndicator())
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Card(
                  color: const Color(0xFF0F3D5E),
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(_scan!['file_name'] ?? '', style: const TextStyle(color: Colors.white, fontSize: 18, fontWeight: FontWeight.bold)),
                        const SizedBox(height: 6),
                        Text('Risk Score: ${_scan!['risk_score']}/100 (${_scan!['risk_level']})', style: const TextStyle(color: Colors.tealAccent, fontWeight: FontWeight.bold)),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                ...detections.map((d) => Card(
                      child: ListTile(
                        title: Text('${d['entity_type']} (${d['data_category']})'),
                        subtitle: Text('Preview: ${d['masked_value']} • Page ${d['page_number']}'),
                        trailing: Text('${((d['confidence'] as num) * 100).round()}%'),
                      ),
                    )),
              ],
            ),
    );
  }
}
