import { createMemoryHistory, createRouter, type RouteLocationNormalized } from 'vue-router'

import AppAdmin from './components/admin.vue'
import AppCreate from './components/create.vue'
import AppDisplayURL from './components/display-url.vue'
import AppExplanation from './components/explanation.vue'
import AppSecretDisplay from './components/secret-display.vue'

function parseExpiresAt(raw: unknown): Date | null {
  if (typeof raw !== 'string' || !raw.trim()) {
    return null
  }
  const d = new Date(raw)
  return Number.isNaN(d.getTime()) ? null : d
}

const routes = [
  {
    component: AppCreate,
    name: 'create',
    path: '/',
  },
  {
    component: AppAdmin,
    name: 'admin',
    path: '/admin',
  },
  {
    component: AppDisplayURL,
    name: 'display-secret-url',
    path: '/display-secret-url',
    props: (route: RouteLocationNormalized) => ({
      expiresAt: parseExpiresAt(route.query.expiresAt),
      notifyToken: typeof route.query.notifyToken === 'string' ? route.query.notifyToken : '',
      receiptToken: typeof route.query.receiptToken === 'string' ? route.query.receiptToken : '',
      secretId: route.query.secretId,
      securePassword: route.query.securePassword,
    }),
  },
  {
    component: AppExplanation,
    name: 'explanation',
    path: '/explanation',
  },
  {
    component: AppSecretDisplay,
    name: 'secret',
    path: '/secret',
    props: (route: RouteLocationNormalized) => ({
      secretId: route.query.secretId,
      securePassword: route.query.securePassword,
    }),
  },
]

const router = createRouter({
  history: createMemoryHistory(),
  routes,
})

export default router
