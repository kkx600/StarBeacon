import { createSession } from '@starbeacon/shared/api.ts';
import { apiPrefix } from './console';
export const session = createSession(apiPrefix);
