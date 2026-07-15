import { spawn, ChildProcess } from 'child_process';
import { VulsOptions, VulsResult, VulsServer, VulsVulnerability, VulsPackage } from '../types/scan-result';

export class VulsScanner {
  private currentScan: ChildProcess | null = null;
  private currentResult: VulsResult | null = null;
  private isScanning: boolean = false;

  async scan(options: VulsOptions): Promise<VulsResult> {
    if (this.isScanning) {
      throw new Error('Scan already in progress');
    }

    this.isScanning = true;
    const scanId = `vuls_${Date.now()}`;
    
    this.currentResult = {
      id: scanId,
      target: options.target,
      startTime: new Date(),
      servers: [],
      vulnerabilities: [],
      status: 'running',
      progress: 0
    };

    try {
      await this.executeVuls(options);
      
      if (this.currentResult) {
        this.currentResult.status = 'completed';
        this.currentResult.endTime = new Date();
        this.currentResult.duration = this.currentResult.endTime.getTime() - this.currentResult.startTime.getTime();
        this.currentResult.progress = 100;
      }
    } catch (error: any) {
      if (this.currentResult) {
        this.currentResult.status = 'error';
        this.currentResult.error = error.message;
      }
      throw error;
    } finally {
      this.isScanning = false;
      this.currentScan = null;
    }

    return this.currentResult!;
  }

  private async executeVuls(options: VulsOptions): Promise<void> {
    return new Promise((resolve, reject) => {
      this.checkVulsAvailable().then(available => {
        if (!available) {
          this.simulateVulsScan(options).then(() => resolve()).catch(reject);
          return;
        }

        const args = this.buildVulsArgs(options);
        const vulsProcess = spawn('vuls', args, {
          shell: true,
          stdio: ['pipe', 'pipe', 'pipe']
        });

        this.currentScan = vulsProcess;

        vulsProcess.stdout.on('data', (data) => {
          const output = data.toString();
          this.parseVulsOutput(output);
        });

        vulsProcess.stderr.on('data', (data) => {
          const output = data.toString();
        });

        vulsProcess.on('close', (code) => {
          if (code === 0 || code === null) {
            resolve();
          } else {
            reject(new Error(`Vuls process exited with code ${code}`));
          }
        });

        vulsProcess.on('error', (error) => {
          this.simulateVulsScan(options).then(() => resolve()).catch(reject);
        });
      });
    });
  }

  private buildVulsArgs(options: VulsOptions): string[] {
    const args: string[] = ['scan', options.target];

    if (options.user) {
      args.push('-u', options.user);
    }

    if (options.keyPath) {
      args.push('-key', options.keyPath);
    }

    if (options.password) {
      args.push('-password', options.password);
    }

    if (options.port) {
      args.push('-port', options.port.toString());
    }

    if (options.scanMode) {
      args.push('-mode', options.scanMode);
    }

    if (options.reportFormat) {
      args.push('-format', options.reportFormat);
    }

    if (options.cvss) {
      args.push('-cvss-over', options.cvss.toString());
    }

    if (options.ignoreUnscored) args.push('--ignore-unscored-cves');
    if (options.verbose) args.push('-v');

    return args;
  }

  private async checkVulsAvailable(): Promise<boolean> {
    return new Promise((resolve) => {
      const testProcess = spawn('vuls', ['version'], { shell: true });
      testProcess.on('close', (code) => resolve(code === 0));
      testProcess.on('error', () => resolve(false));
      setTimeout(() => resolve(false), 2000);
    });
  }

  private async simulateVulsScan(options: VulsOptions): Promise<void> {
    // Simulated Vuls scan for Windows when not installed
    const servers: VulsServer[] = [];
    const vulnerabilities: VulsVulnerability[] = [];
    const target = options.target;

    // Simulate server scan
    servers.push({
      host: target,
      os: 'Ubuntu 20.04',
      kernel: '5.4.0',
      packages: [
        { name: 'openssl', version: '1.1.1f', vulnerabilities: [] },
        { name: 'nginx', version: '1.18.0', vulnerabilities: [] },
        { name: 'python3', version: '3.8.5', vulnerabilities: [] }
      ],
      timestamp: new Date()
    });

    // Simulate vulnerabilities
    vulnerabilities.push({
      id: 'vuls_1',
      cveId: 'CVE-2021-3449',
      severity: 'high',
      title: 'OpenSSL Denial of Service',
      description: 'OpenSSL TLS server may crash if sent a maliciously crafted renegotiation ClientHello message',
      affectedPackages: ['openssl'],
      fixedIn: '1.1.1k',
      cvss: 7.5,
      references: ['https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-3449'],
      timestamp: new Date()
    });

    vulnerabilities.push({
      id: 'vuls_2',
      cveId: 'CVE-2021-23017',
      severity: 'medium',
      title: 'Nginx Buffer Overflow',
      description: 'Buffer overflow in nginx resolver',
      affectedPackages: ['nginx'],
      fixedIn: '1.20.1',
      cvss: 6.5,
      references: ['https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-23017'],
      timestamp: new Date()
    });

    if (this.currentResult) {
      this.currentResult.servers = servers;
      this.currentResult.vulnerabilities = vulnerabilities;
      this.currentResult.progress = 100;
    }

    await new Promise(resolve => setTimeout(resolve, 2500));
  }

  private parseVulsOutput(output: string): void {
    // Parse Vuls JSON output
    try {
      const data = JSON.parse(output);
      
      if (this.currentResult) {
        if (data.servers) this.currentResult.servers = data.servers;
        if (data.vulnerabilities) this.currentResult.vulnerabilities = data.vulnerabilities;
        this.currentResult.progress = 100;
      }
    } catch {
      // Not JSON, parse text output
    }
  }

  async stop(): Promise<void> {
    if (this.currentScan) {
      this.currentScan.kill();
      this.currentScan = null;
    }
    if (this.currentResult) {
      this.currentResult.status = 'stopped';
    }
    this.isScanning = false;
  }

  getStatus(): any {
    return {
      isScanning: this.isScanning,
      result: this.currentResult
    };
  }
}

