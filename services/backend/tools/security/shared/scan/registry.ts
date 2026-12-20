// Every non-dependency scan kind the workbench knows. Order = display order.
import type { ScanKind } from './types.js';
import { apiKind } from '../../../api/schemathesis/kind.js';
import { secretsKind } from '../../secrets/gitleaks/kind.js';
import { iacKind } from '../../infrastructure/checkov/kind.js';

export const SCAN_KINDS: ScanKind[] = [apiKind, secretsKind, iacKind];
