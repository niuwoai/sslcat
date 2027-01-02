import React, { useMemo, useState } from 'react'
import {
  Box,
  Badge,
  Flex,
  HStack,
  VStack,
  Text,
  Input,
  InputGroup,
  InputLeftElement,
  InputRightElement,
  Button,
  Icon,
  useColorModeValue,
  Wrap,
  WrapItem,
  Tooltip,
} from '@chakra-ui/react'
import {
  FiSearch,
  FiX,
  FiShield,
  FiCheckCircle,
  FiSlash,
  FiGitBranch,
  FiAlertTriangle,
} from 'react-icons/fi'

export interface FlowBackend {
  id?: string
  host: string
  port: number
  weight?: number
  enabled?: boolean
}

export interface FlowPathPrefixRule {
  name?: string
  description?: string
  enabled: boolean
  prefixes: string[]
  exact: boolean
  backends: FlowBackend[]
  load_balancer_algorithm?: string
}

export interface FlowBackendStat {
  id: string
  host: string
  port: number
  is_healthy: boolean
  average_response_time?: number
}

export interface SiteRoutingFlowProps {
  domain: string
  enabled: boolean
  sslOnly?: boolean
  pathPrefixes?: string[]
  pathExact?: boolean
  unmatchedBehavior?: string
  unmatchedRedirectURL?: string
  globalUnmatchedBehavior?: string
  globalUnmatchedRedirectURL?: string
  pathPrefixRules?: FlowPathPrefixRule[]
  backends: FlowBackend[]
  loadBalancerAlgorithm?: string
  backendStats?: FlowBackendStat[]
  authEnabled?: boolean
  authScope?: string
  authPublicPaths?: string[]
  authProtectedPaths?: string[]
  compact?: boolean
}

interface SimulationResult {
  rawInput: string
  pathOnly: string
  outcome: 'disabled' | 'blocked_unsafe' | 'blocked_unmatched' | 'sub_route' | 'default_route'
  matchedSubRouteIndex?: number
  matchedPrefix?: string
  requiresAuth?: boolean
  authNote?: string
  summary: string
  targetLabel: string
}

const UNMATCHED_LABELS: Record<string, { code: string; title: string; color: string }> = {
  '404': { code: '404', title: '404 Not Found', color: '#E53E3E' },
  '503': { code: '503', title: '503 Service Unavailable', color: '#DD6B20' },
  '502': { code: '502', title: '502 Bad Gateway', color: '#D69E2E' },
  '302': { code: '302', title: '302 Redirect', color: '#3182CE' },
  blank: { code: '200', title: '200 Blank', color: '#718096' },
}

function isUnsafePath(raw: string): string | null {
  if (!raw) return '路径为空'
  if (raw.includes('\\') || raw.includes('\x00')) return '包含反斜杠(\\)或空字节'
  if (raw.includes('//')) return '包含重复斜杠(//)'
  const segs = raw.split('/')
  if (segs.some((s) => s === '.' || s === '..')) return '包含点段(. 或 ..)'
  const lower = raw.toLowerCase()
  if (
    lower.includes('%2f') ||
    lower.includes('%2e') ||
    lower.includes('%5c') ||
    lower.includes('%00')
  ) {
    return '包含编码分隔符(%2f/%2e/%5c/%00)'
  }
  return null
}

function normalizeAuthPath(raw: string): { exact: boolean; path: string } | null {
  const s = raw.trim()
  if (!s) return null
  if (s.startsWith('=')) {
    const p = s.slice(1).trim()
    return p.startsWith('/') ? { exact: true, path: p } : null
  }
  return s.startsWith('/') ? { exact: false, path: s } : null
}

function matchesAuthRule(ruleRaw: string, reqPath: string): boolean {
  const parsed = normalizeAuthPath(ruleRaw)
  if (!parsed) return false
  const clean = reqPath.length > 1 && reqPath.endsWith('/') ? reqPath.slice(0, -1) : reqPath
  const target = parsed.path.length > 1 && parsed.path.endsWith('/') ? parsed.path.slice(0, -1) : parsed.path
  if (parsed.exact) return clean === target
  return clean === target || clean.startsWith(target + '/')
}

function formatBackendSummary(backends: FlowBackend[]): string {
  const active = backends.filter((b) => b.enabled !== false && b.host)
  if (active.length === 0) return '未配置可用后端'
  if (active.length === 1) return `${active[0].host}:${active[0].port}`
  return `${active[0].host}:${active[0].port} 等 ${active.length} 个后端`
}

function truncateText(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text
  return text.slice(0, maxLen - 1) + '…'
}

function simulateRequest(input: string, props: SiteRoutingFlowProps): SimulationResult | null {
  const rawInput = input.trim()
  if (!rawInput) return null

  const normalizedInput = rawInput.startsWith('/') ? rawInput : '/' + rawInput
  const qIdx = normalizedInput.indexOf('?')
  const pathOnly = qIdx >= 0 ? normalizedInput.slice(0, qIdx) : normalizedInput
  const effUnmatched = (props.unmatchedBehavior || props.globalUnmatchedBehavior || '503').toLowerCase()
  const unmatchedMeta = UNMATCHED_LABELS[effUnmatched] || UNMATCHED_LABELS['502']
  const unmatchedLabel =
    effUnmatched === '302'
      ? `302 → ${props.unmatchedRedirectURL || props.globalUnmatchedRedirectURL || 'https://sslcat.com'}`
      : unmatchedMeta.title

  if (!props.enabled) {
    return {
      rawInput: normalizedInput,
      pathOnly,
      outcome: 'disabled',
      summary: `站点已禁用 → 走全局未匹配策略 (${unmatchedLabel})`,
      targetLabel: unmatchedLabel,
    }
  }

  const prefixes = (props.pathPrefixes || []).map((p) => p.trim()).filter(Boolean)
  const unsafeReason = isUnsafePath(pathOnly)

  if (prefixes.length > 0) {
    if (unsafeReason) {
      return {
        rawInput: normalizedInput,
        pathOnly,
        outcome: 'blocked_unsafe',
        summary: `异常路径拦截（${unsafeReason}）→ SSLcat 直接返回 ${unmatchedLabel}（不转发后端、不弹登录页）`,
        targetLabel: unmatchedLabel,
      }
    }
    const matchedSitePrefix = prefixes.find((pre) =>
      props.pathExact ? pathOnly === pre : pathOnly.startsWith(pre)
    )
    if (!matchedSitePrefix) {
      return {
        rawInput: normalizedInput,
        pathOnly,
        outcome: 'blocked_unmatched',
        summary: `未命中站点路径白名单（${props.pathExact ? '精确' : '前缀'}: ${prefixes.join(', ')}）→ SSLcat 直接返回 ${unmatchedLabel}（不转发后端）`,
        targetLabel: unmatchedLabel,
      }
    }
  }

  // Evaluate auth requirement for allowed paths
  let requiresAuth = false
  let authNote = ''
  if (props.authEnabled) {
    const scope = (props.authScope || 'protect_all').toLowerCase()
    if (unsafeReason) {
      requiresAuth = true
      authNote = '异常路径强制认证'
    } else if (scope === 'protect_paths') {
      const protectedList = props.authProtectedPaths || []
      const hit = protectedList.find((r) => matchesAuthRule(r, pathOnly))
      requiresAuth = Boolean(hit) || protectedList.length === 0
      authNote = hit ? `命中受保护路径 (${hit}) → 需登录认证` : '未命中受保护路径 → 公开直通'
    } else {
      const publicList = props.authPublicPaths || []
      const hit = publicList.find((r) => matchesAuthRule(r, pathOnly))
      requiresAuth = !hit
      authNote = hit ? `命中免认证白名单 (${hit}) → 公开直通` : '全站保护 → 需登录认证'
    }
  }

  // Evaluate PathPrefixRules (longest prefix wins; exact beats prefix on tie)
  const subRules = props.pathPrefixRules || []
  let bestIdx = -1
  let bestPrefix = ''
  let bestExact = false

  if (!unsafeReason) {
    subRules.forEach((rule, idx) => {
      if (!rule.enabled) return
      ;(rule.prefixes || []).forEach((pre) => {
        const matched = rule.exact ? pathOnly === pre : pathOnly.startsWith(pre)
        if (!matched) return
        if (
          bestIdx < 0 ||
          pre.length > bestPrefix.length ||
          (pre.length === bestPrefix.length && rule.exact && !bestExact)
        ) {
          bestIdx = idx
          bestPrefix = pre
          bestExact = rule.exact
        }
      })
    })
  }

  if (bestIdx >= 0) {
    const sub = subRules[bestIdx]
    const target = formatBackendSummary(sub.backends || [])
    return {
      rawInput: normalizedInput,
      pathOnly,
      outcome: 'sub_route',
      matchedSubRouteIndex: bestIdx,
      matchedPrefix: bestPrefix,
      requiresAuth,
      authNote,
      summary: `命中子路由「${sub.name || `规则 #${bestIdx + 1}`}」(${sub.exact ? '=' : '前缀'} ${bestPrefix})${authNote ? ` · ${authNote}` : ''} → 转发至 ${target}`,
      targetLabel: target,
    }
  }

  const defaultTarget = formatBackendSummary(props.backends || [])
  return {
    rawInput: normalizedInput,
    pathOnly,
    outcome: 'default_route',
    requiresAuth,
    authNote,
    summary: `${prefixes.length > 0 ? '通过站点路径白名单' : '全路径放行'}${authNote ? ` · ${authNote}` : ''} → 转发至默认后端 ${defaultTarget}`,
    targetLabel: defaultTarget,
  }
}

const SiteRoutingFlowDiagram: React.FC<SiteRoutingFlowProps> = (props) => {
  const [testPath, setTestPath] = useState('')

  const cardBg = useColorModeValue('white', 'gray.800')
  const canvasBg = useColorModeValue('#F8FAFC', '#131926')
  const borderColor = useColorModeValue('gray.200', 'whiteAlpha.200')
  const nodeBg = useColorModeValue('#FFFFFF', '#1E2738')
  const nodeBorder = useColorModeValue('#CBD5E0', '#39465E')
  const textPrimary = useColorModeValue('#1A202C', '#F7FAFC')
  const textMuted = useColorModeValue('#64748B', '#94A3B8')
  const subtleBg = useColorModeValue('gray.50', 'whiteAlpha.50')

  const prefixes = useMemo(
    () => (props.pathPrefixes || []).map((p) => p.trim()).filter(Boolean),
    [props.pathPrefixes]
  )
  const hasSiteGate = prefixes.length > 0
  const subRules = props.pathPrefixRules || []
  const effUnmatched = (props.unmatchedBehavior || props.globalUnmatchedBehavior || '503').toLowerCase()
  const isSiteUnmatchedOverride = Boolean(props.unmatchedBehavior)
  const unmatchedMeta = UNMATCHED_LABELS[effUnmatched] || UNMATCHED_LABELS['502']
  const effectiveRedirectURL =
    props.unmatchedRedirectURL || props.globalUnmatchedRedirectURL || 'https://sslcat.com'

  const sim = useMemo(() => simulateRequest(testPath, props), [testPath, props])

  // Build quick-test sample paths tailored to this site's rules
  const samplePaths = useMemo(() => {
    const samples: string[] = []
    const pushUnique = (p: string) => {
      if (p && !samples.includes(p)) samples.push(p)
    }
    if (prefixes.length > 0) {
      const first = prefixes[0]
      pushUnique(first)
      pushUnique(`${first}?x=1`)
      if (props.pathExact) {
        pushUnique(first.endsWith('/') ? first.slice(0, -1) || '/' : `${first}/`)
        pushUnique(`${first}foo`)
      }
      pushUnique('/admin')
      pushUnique(`/${first}`)
    } else {
      pushUnique('/')
    }
    subRules.slice(0, 2).forEach((r) => {
      if (r.prefixes?.length) pushUnique(r.prefixes[0])
    })
    if (props.authEnabled) {
      if (props.authPublicPaths?.length) {
        pushUnique(props.authPublicPaths[0].replace(/^=/, ''))
      }
      if (props.authProtectedPaths?.length) {
        pushUnique(props.authProtectedPaths[0].replace(/^=/, ''))
      }
    }
    return samples.slice(0, 6)
  }, [prefixes, props.pathExact, subRules, props.authEnabled, props.authPublicPaths, props.authProtectedPaths])

  // Build right-side flow lanes:
  // 1) Each PathPrefixRule (in order)
  // 2) Default backend lane
  // 3) Unmatched rejection lane (whenever site path gate is active)
  type Lane =
    | { kind: 'sub'; index: number; rule: FlowPathPrefixRule }
    | { kind: 'default' }
    | { kind: 'unmatched' }

  const lanes: Lane[] = useMemo(() => {
    const list: Lane[] = []
    subRules.forEach((rule, index) => {
      list.push({ kind: 'sub', index, rule })
    })
    list.push({ kind: 'default' })
    if (hasSiteGate) {
      list.push({ kind: 'unmatched' })
    }
    return list
  }, [subRules, hasSiteGate])

  // SVG Layout metrics
  const SVG_W = 980
  const LANE_H = 92
  const TOP_PAD = 36
  const BOT_PAD = 28
  const SVG_H = Math.max(220, TOP_PAD + lanes.length * LANE_H + BOT_PAD)

  const laneCenterY = (laneIdx: number) => TOP_PAD + laneIdx * LANE_H + LANE_H / 2
  const midY = (laneCenterY(0) + laneCenterY(lanes.length - 1)) / 2

  // Column coordinates
  const C1_X = 16
  const C1_W = 176
  const C2_X = 248
  const C2_W = 204
  const C3_X = 516
  const C3_W = 204
  const C4_X = 776
  const C4_W = 188

  const bezier = (x1: number, y1: number, x2: number, y2: number) => {
    const mx = (x1 + x2) / 2
    return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`
  }

  const isLaneActive = (lane: Lane): boolean => {
    if (!sim) return true
    if (lane.kind === 'unmatched') {
      return sim.outcome === 'blocked_unmatched' || sim.outcome === 'blocked_unsafe'
    }
    if (lane.kind === 'sub') {
      return sim.outcome === 'sub_route' && sim.matchedSubRouteIndex === lane.index
    }
    return sim.outcome === 'default_route'
  }

  const activeBackends = (props.backends || []).filter((b) => b.enabled !== false && b.host)
  const healthyCount = props.backendStats
    ? props.backendStats.filter((s) => s.is_healthy).length
    : null

  return (
    <Box
      borderWidth="1px"
      borderColor={borderColor}
      borderRadius="xl"
      bg={cardBg}
      overflow="hidden"
      boxShadow="sm"
    >
      {/* Header + Interactive Path Simulator */}
      <Box px={5} py={4} borderBottomWidth="1px" borderColor={borderColor} bg={subtleBg}>
        <Flex justify="space-between" align="center" flexWrap="wrap" gap={3} mb={3}>
          <HStack spacing={2}>
            <Icon as={FiGitBranch} color="blue.500" boxSize={5} />
            <Text fontWeight="bold" fontSize="md">
              站点流量分流走向图
            </Text>
            <Badge colorScheme={hasSiteGate ? 'orange' : 'green'} variant="subtle">
              {hasSiteGate
                ? `白名单模式 (${props.pathExact ? '精确匹配' : '前缀匹配'} · ${prefixes.length}条)`
                : '全路径放行'}
            </Badge>
            {subRules.length > 0 && (
              <Badge colorScheme="purple" variant="subtle">
                {subRules.filter((r) => r.enabled).length}/{subRules.length} 条子路由
              </Badge>
            )}
            {props.authEnabled && (
              <Badge colorScheme="cyan" variant="subtle">
                <HStack spacing={1} display="inline-flex">
                  <Icon as={FiShield} boxSize={3} />
                  <span>
                    {props.authScope === 'protect_paths' ? '按路径鉴权' : '全站鉴权'}
                  </span>
                </HStack>
              </Badge>
            )}
          </HStack>
          <Text fontSize="xs" color="gray.500">
            优先级：精确域名 &gt; 通配域名 → 站点路径白名单 → 最长子路由 → 默认后端
          </Text>
        </Flex>

        {/* Path Simulator Input */}
        <VStack align="stretch" spacing={2}>
          <Flex gap={2} flexWrap="wrap" align="center">
            <InputGroup size="sm" maxW={{ base: '100%', md: '360px' }}>
              <InputLeftElement pointerEvents="none">
                <Icon as={FiSearch} color="gray.400" />
              </InputLeftElement>
              <Input
                value={testPath}
                onChange={(e) => setTestPath(e.target.value)}
                placeholder="输入请求路径试算走向，例如 /mcp?x=1 或 /admin"
                fontFamily="mono"
                bg={cardBg}
                borderRadius="md"
              />
              {testPath && (
                <InputRightElement>
                  <Button
                    size="xs"
                    variant="ghost"
                    onClick={() => setTestPath('')}
                    aria-label="清空试算"
                  >
                    <Icon as={FiX} />
                  </Button>
                </InputRightElement>
              )}
            </InputGroup>

            <Wrap spacing={1.5} align="center">
              <WrapItem>
                <Text fontSize="xs" color="gray.500">
                  快捷试算:
                </Text>
              </WrapItem>
              {samplePaths.map((sp) => (
                <WrapItem key={sp}>
                  <Button
                    size="xs"
                    variant={testPath === sp ? 'solid' : 'outline'}
                    colorScheme={testPath === sp ? 'blue' : 'gray'}
                    fontFamily="mono"
                    onClick={() => setTestPath(testPath === sp ? '' : sp)}
                  >
                    {sp}
                  </Button>
                </WrapItem>
              ))}
            </Wrap>
          </Flex>

          {sim && (
            <Flex
              px={3}
              py={2}
              borderRadius="md"
              align="center"
              gap={2}
              fontSize="xs"
              bg={
                sim.outcome === 'blocked_unmatched' ||
                sim.outcome === 'blocked_unsafe' ||
                sim.outcome === 'disabled'
                  ? 'red.50'
                  : sim.outcome === 'sub_route'
                    ? 'purple.50'
                    : 'green.50'
              }
              color={
                sim.outcome === 'blocked_unmatched' ||
                sim.outcome === 'blocked_unsafe' ||
                sim.outcome === 'disabled'
                  ? 'red.700'
                  : sim.outcome === 'sub_route'
                    ? 'purple.700'
                    : 'green.700'
              }
              _dark={{
                bg:
                  sim.outcome === 'blocked_unmatched' ||
                  sim.outcome === 'blocked_unsafe' ||
                  sim.outcome === 'disabled'
                    ? 'rgba(229, 62, 62, 0.16)'
                    : sim.outcome === 'sub_route'
                      ? 'rgba(128, 90, 213, 0.18)'
                      : 'rgba(56, 161, 105, 0.18)',
                color:
                  sim.outcome === 'blocked_unmatched' ||
                  sim.outcome === 'blocked_unsafe' ||
                  sim.outcome === 'disabled'
                    ? 'red.200'
                    : sim.outcome === 'sub_route'
                      ? 'purple.200'
                      : 'green.200',
              }}
            >
              <Icon
                as={
                  sim.outcome === 'blocked_unsafe'
                    ? FiAlertTriangle
                    : sim.outcome === 'blocked_unmatched' || sim.outcome === 'disabled'
                      ? FiSlash
                      : FiCheckCircle
                }
                boxSize={4}
                flexShrink={0}
              />
              <Text fontWeight="medium">
                <Text as="span" fontFamily="mono" mr={2}>
                  GET {sim.rawInput}
                </Text>
                {sim.summary}
              </Text>
            </Flex>
          )}
        </VStack>
      </Box>

      {/* SVG Routing Flow Canvas */}
      <Box
        p={props.compact ? 3 : 4}
        bg={canvasBg}
        overflowX="auto"
        sx={{
          '@keyframes routeFlowDash': {
            '0%': { strokeDashoffset: 24 },
            '100%': { strokeDashoffset: 0 },
          },
        }}
      >
        <Box minW="860px">
          <svg
            viewBox={`0 0 ${SVG_W} ${SVG_H}`}
            width="100%"
            height="auto"
            role="img"
            aria-label={`${props.domain || '站点'} 流量分流走向图`}
          >
            <defs>
              <marker id="arrow-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#3182CE" />
              </marker>
              <marker id="arrow-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#38A169" />
              </marker>
              <marker id="arrow-purple" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#805AD5" />
              </marker>
              <marker id="arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#E53E3E" />
              </marker>
              <marker id="arrow-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#94A3B8" />
              </marker>
            </defs>

            {/* Stage Column Headers */}
            <text x={C1_X + C1_W / 2} y={18} textAnchor="middle" fontSize="11" fontWeight="600" fill={textMuted}>
              1. 入口域名
            </text>
            <text x={C2_X + C2_W / 2} y={18} textAnchor="middle" fontSize="11" fontWeight="600" fill={textMuted}>
              2. 站点路径白名单闸门
            </text>
            <text x={C3_X + C3_W / 2} y={18} textAnchor="middle" fontSize="11" fontWeight="600" fill={textMuted}>
              3. 分流规则 / 鉴权
            </text>
            <text x={C4_X + C4_W / 2} y={18} textAnchor="middle" fontSize="11" fontWeight="600" fill={textMuted}>
              4. 目标后端 / 终态响应
            </text>

            {/* Connector: Stage 1 -> Stage 2 */}
            <path
              d={bezier(C1_X + C1_W, midY, C2_X - 4, midY)}
              fill="none"
              stroke={props.enabled ? '#3182CE' : '#94A3B8'}
              strokeWidth={sim ? 2.8 : 2.2}
              strokeDasharray="6 6"
              markerEnd={props.enabled ? 'url(#arrow-blue)' : 'url(#arrow-muted)'}
              style={{
                animation: props.enabled ? 'routeFlowDash 1.1s linear infinite' : undefined,
              }}
            />

            {/* Connectors: Stage 2 -> Stage 3 -> Stage 4 for each lane */}
            {lanes.map((lane, idx) => {
              const cy = laneCenterY(idx)
              const active = isLaneActive(lane)
              const isDisabledSub = lane.kind === 'sub' && !lane.rule.enabled
              const opacity = !props.enabled ? 0.35 : isDisabledSub ? 0.45 : active ? 1 : 0.22

              const strokeColor =
                lane.kind === 'unmatched'
                  ? '#E53E3E'
                  : lane.kind === 'sub'
                    ? isDisabledSub
                      ? '#94A3B8'
                      : '#805AD5'
                    : '#38A169'
              const marker =
                lane.kind === 'unmatched'
                  ? 'url(#arrow-red)'
                  : lane.kind === 'sub'
                    ? isDisabledSub
                      ? 'url(#arrow-muted)'
                      : 'url(#arrow-purple)'
                    : 'url(#arrow-teal)'

              const animateFlow = props.enabled && !isDisabledSub && active

              return (
                <g key={`edges-${idx}`} opacity={opacity}>
                  {/* Stage 2 -> Stage 3 */}
                  <path
                    d={bezier(C2_X + C2_W, midY, C3_X - 4, cy)}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth={sim && active ? 3 : 2}
                    strokeDasharray={lane.kind === 'unmatched' ? '5 5' : '6 6'}
                    markerEnd={marker}
                    style={{
                      animation: animateFlow ? 'routeFlowDash 1.1s linear infinite' : undefined,
                    }}
                  />
                  {/* Stage 3 -> Stage 4 */}
                  <path
                    d={bezier(C3_X + C3_W, cy, C4_X - 4, cy)}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth={sim && active ? 3 : 2}
                    strokeDasharray={lane.kind === 'unmatched' ? '5 5' : '6 6'}
                    markerEnd={marker}
                    style={{
                      animation: animateFlow ? 'routeFlowDash 1.1s linear infinite' : undefined,
                    }}
                  />
                </g>
              )
            })}

            {/* STAGE 1 NODE: Ingress Domain */}
            <g opacity={props.enabled ? 1 : 0.65}>
              <rect
                x={C1_X}
                y={midY - 40}
                width={C1_W}
                height={80}
                rx={12}
                fill={nodeBg}
                stroke={props.enabled ? '#3182CE' : '#A0AEC0'}
                strokeWidth={2}
              />
              <rect
                x={C1_X}
                y={midY - 40}
                width={6}
                height={80}
                rx={3}
                fill={props.enabled ? '#3182CE' : '#A0AEC0'}
              />
              <text x={C1_X + 16} y={midY - 14} fontSize="10" fontWeight="700" fill="#3182CE">
                {props.sslOnly ? 'HTTPS (强制)' : 'HTTP / HTTPS'}
              </text>
              <text x={C1_X + 16} y={midY + 6} fontSize="12.5" fontWeight="700" fontFamily="monospace" fill={textPrimary}>
                {truncateText(props.domain || '(未填写域名)', 19)}
              </text>
              <text x={C1_X + 16} y={midY + 25} fontSize="10.5" fill={props.enabled ? '#38A169' : '#E53E3E'}>
                {props.enabled ? '● 规则已启用' : '● 规则已禁用'}
              </text>
            </g>

            {/* STAGE 2 NODE: Site Path Whitelist Gate */}
            <g opacity={props.enabled ? 1 : 0.5}>
              <rect
                x={C2_X}
                y={midY - 44}
                width={C2_W}
                height={88}
                rx={12}
                fill={nodeBg}
                stroke={hasSiteGate ? '#DD6B20' : '#38A169'}
                strokeWidth={2}
              />
              <rect
                x={C2_X}
                y={midY - 44}
                width={6}
                height={88}
                rx={3}
                fill={hasSiteGate ? '#DD6B20' : '#38A169'}
              />
              <text
                x={C2_X + 16}
                y={midY - 18}
                fontSize="10.5"
                fontWeight="700"
                fill={hasSiteGate ? '#DD6B20' : '#38A169'}
              >
                {hasSiteGate
                  ? props.pathExact
                    ? '路径白名单 · 精确匹配'
                    : '路径白名单 · 前缀匹配'
                  : '无路径白名单限制'}
              </text>
              <text x={C2_X + 16} y={midY + 2} fontSize="12" fontWeight="600" fontFamily="monospace" fill={textPrimary}>
                {hasSiteGate
                  ? truncateText(prefixes.slice(0, 2).join(', '), 22)
                  : '/* (放行全部路径)'}
              </text>
              <text x={C2_X + 16} y={midY + 22} fontSize="10" fill={textMuted}>
                {hasSiteGate
                  ? prefixes.length > 2
                    ? `共 ${prefixes.length} 条 · 拦截 // .. %2f \\`
                    : 'fail-closed: 拦截 // .. %2f \\'
                  : '所有路径进入下一步分流'}
              </text>
            </g>

            {/* STAGE 3 & 4 NODES per lane */}
            {lanes.map((lane, idx) => {
              const cy = laneCenterY(idx)
              const active = isLaneActive(lane)
              const isDisabledSub = lane.kind === 'sub' && !lane.rule.enabled
              const opacity = !props.enabled ? 0.35 : isDisabledSub ? 0.5 : active ? 1 : 0.25

              if (lane.kind === 'sub') {
                const sub = lane.rule
                const prefixPreview = (sub.prefixes || []).join(', ') || '(未配置前缀)'
                const targetPreview = formatBackendSummary(sub.backends || [])
                return (
                  <g key={`lane-sub-${idx}`} opacity={opacity}>
                    {/* Stage 3: Sub-route Rule */}
                    <rect
                      x={C3_X}
                      y={cy - 34}
                      width={C3_W}
                      height={68}
                      rx={10}
                      fill={nodeBg}
                      stroke={isDisabledSub ? nodeBorder : '#805AD5'}
                      strokeWidth={sim && active ? 2.5 : 1.6}
                    />
                    <text x={C3_X + 12} y={cy - 12} fontSize="10.5" fontWeight="700" fill={isDisabledSub ? textMuted : '#805AD5'}>
                      {truncateText(`子路由: ${sub.name || `#${lane.index + 1}`}`, 20)}
                      {isDisabledSub ? ' (禁用)' : ''}
                    </text>
                    <text x={C3_X + 12} y={cy + 6} fontSize="11.5" fontFamily="monospace" fontWeight="600" fill={textPrimary}>
                      {truncateText(`${sub.exact ? '=' : ''}${prefixPreview}`, 22)}
                    </text>
                    <text x={C3_X + 12} y={cy + 23} fontSize="9.8" fill={textMuted}>
                      {sub.exact ? '精确匹配 · 优先于默认后端' : '前缀匹配 · 最长优先'}
                    </text>

                    {/* Stage 4: Sub-route Backend */}
                    <rect
                      x={C4_X}
                      y={cy - 34}
                      width={C4_W}
                      height={68}
                      rx={10}
                      fill={nodeBg}
                      stroke={isDisabledSub ? nodeBorder : '#805AD5'}
                      strokeWidth={sim && active ? 2.5 : 1.6}
                    />
                    <text x={C4_X + 12} y={cy - 12} fontSize="10" fontWeight="700" fill={isDisabledSub ? textMuted : '#805AD5'}>
                      子路由上游 ({(sub.backends || []).filter((b) => b.enabled !== false).length})
                    </text>
                    <text x={C4_X + 12} y={cy + 8} fontSize="11.5" fontFamily="monospace" fontWeight="700" fill={textPrimary}>
                      {truncateText(targetPreview, 20)}
                    </text>
                    <text x={C4_X + 12} y={cy + 24} fontSize="9.8" fill={textMuted}>
                      {props.authEnabled ? '继承站点访问控制' : '直接反向代理转发'}
                    </text>
                  </g>
                )
              }

              if (lane.kind === 'default') {
                const defaultTarget = formatBackendSummary(activeBackends)
                const authDesc = props.authEnabled
                  ? props.authScope === 'protect_paths'
                    ? `仅保护 ${(props.authProtectedPaths || []).length} 条路径`
                    : `全站保护 (豁免 ${(props.authPublicPaths || []).length} 条)`
                  : '无登录拦截 · 直接转发'
                return (
                  <g key="lane-default" opacity={opacity}>
                    {/* Stage 3: Default Route / Auth Gate */}
                    <rect
                      x={C3_X}
                      y={cy - 34}
                      width={C3_W}
                      height={68}
                      rx={10}
                      fill={nodeBg}
                      stroke={props.authEnabled ? '#00B5D8' : '#38A169'}
                      strokeWidth={sim && active ? 2.5 : 1.8}
                    />
                    <text
                      x={C3_X + 12}
                      y={cy - 12}
                      fontSize="10.5"
                      fontWeight="700"
                      fill={props.authEnabled ? '#00A3C4' : '#38A169'}
                    >
                      {subRules.length > 0 ? '默认路由（其余放行路径）' : '命中放行路径'}
                    </text>
                    <text x={C3_X + 12} y={cy + 6} fontSize="11.5" fontWeight="600" fill={textPrimary}>
                      {props.authEnabled ? '🔒 访问控制检查' : '✓ 直接进入上游转发'}
                    </text>
                    <text x={C3_X + 12} y={cy + 23} fontSize="9.8" fill={textMuted}>
                      {truncateText(authDesc, 26)}
                    </text>

                    {/* Stage 4: Default Backends */}
                    <rect
                      x={C4_X}
                      y={cy - 34}
                      width={C4_W}
                      height={68}
                      rx={10}
                      fill={nodeBg}
                      stroke="#38A169"
                      strokeWidth={sim && active ? 2.5 : 1.8}
                    />
                    <text x={C4_X + 12} y={cy - 12} fontSize="10" fontWeight="700" fill="#38A169">
                      {activeBackends.length > 1
                        ? `默认后端组 (${activeBackends.length} 台)`
                        : '默认上游后端'}
                    </text>
                    <text x={C4_X + 12} y={cy + 8} fontSize="11.5" fontFamily="monospace" fontWeight="700" fill={textPrimary}>
                      {truncateText(defaultTarget, 20)}
                    </text>
                    <text x={C4_X + 12} y={cy + 24} fontSize="9.8" fill={textMuted}>
                      {healthyCount !== null && props.backendStats
                        ? `健康 ${healthyCount}/${props.backendStats.length}`
                        : activeBackends.length > 1
                          ? `算法: ${props.loadBalancerAlgorithm || 'round_robin'}`
                          : '保留 Query / Header 转发'}
                    </text>
                  </g>
                )
              }

              // Unmatched Rejection Lane
              return (
                <g key="lane-unmatched" opacity={opacity}>
                  {/* Stage 3: Blocked Gate Notice */}
                  <rect
                    x={C3_X}
                    y={cy - 34}
                    width={C3_W}
                    height={68}
                    rx={10}
                    fill={nodeBg}
                    stroke="#E53E3E"
                    strokeDasharray="4 3"
                    strokeWidth={sim && active ? 2.5 : 1.6}
                  />
                  <text x={C3_X + 12} y={cy - 12} fontSize="10.5" fontWeight="700" fill="#E53E3E">
                    未命中白名单 / 异常路径
                  </text>
                  <text x={C3_X + 12} y={cy + 6} fontSize="11.5" fontWeight="600" fill={textPrimary}>
                    SSLcat 边缘直接拦截
                  </text>
                  <text x={C3_X + 12} y={cy + 23} fontSize="9.8" fill={textMuted}>
                    不触达后端 · 不弹登录页 · 不回落通配
                  </text>

                  {/* Stage 4: Terminal Unmatched Response */}
                  <rect
                    x={C4_X}
                    y={cy - 34}
                    width={C4_W}
                    height={68}
                    rx={10}
                    fill={nodeBg}
                    stroke={unmatchedMeta.color}
                    strokeWidth={sim && active ? 2.8 : 2}
                  />
                  <text x={C4_X + 12} y={cy - 12} fontSize="10" fontWeight="700" fill={unmatchedMeta.color}>
                    {isSiteUnmatchedOverride ? '站点独立未匹配策略' : '继承全局未匹配策略'}
                  </text>
                  <text x={C4_X + 12} y={cy + 8} fontSize="12.5" fontFamily="monospace" fontWeight="800" fill={unmatchedMeta.color}>
                    HTTP {unmatchedMeta.title}
                  </text>
                  <text x={C4_X + 12} y={cy + 24} fontSize="9.8" fill={textMuted}>
                    {effUnmatched === '302'
                      ? truncateText(`→ ${effectiveRedirectURL}`, 24)
                      : '0 后端请求消耗'}
                  </text>
                </g>
              )
            })}
          </svg>
        </Box>
      </Box>

      {/* Bottom Legend */}
      <Flex
        px={5}
        py={2.5}
        borderTopWidth="1px"
        borderColor={borderColor}
        bg={subtleBg}
        justify="space-between"
        align="center"
        flexWrap="wrap"
        gap={3}
        fontSize="xs"
        color="gray.500"
      >
        <HStack spacing={4} flexWrap="wrap">
          <HStack spacing={1.5}>
            <Box w={2.5} h={2.5} borderRadius="full" bg="green.500" />
            <Text>默认后端放行</Text>
          </HStack>
          {subRules.length > 0 && (
            <HStack spacing={1.5}>
              <Box w={2.5} h={2.5} borderRadius="full" bg="purple.500" />
              <Text>子路由分流 (PathPrefixRules)</Text>
            </HStack>
          )}
          {hasSiteGate && (
            <HStack spacing={1.5}>
              <Box w={2.5} h={2.5} borderRadius="full" bg="red.500" />
              <Text>白名单拦截直接响应</Text>
            </HStack>
          )}
          {props.authEnabled && (
            <HStack spacing={1.5}>
              <Box w={2.5} h={2.5} borderRadius="full" bg="cyan.500" />
              <Text>访问控制检查</Text>
            </HStack>
          )}
        </HStack>
        <Tooltip label="规则中出现编码斜杠(%2f)、反斜杠(\)、点段(. / ..)或重复斜杠(//)时会自动拒绝匹配">
          <Text cursor="help" textDecoration="underline dotted">
            路径绕过防护: 已启用 (Fail-Closed)
          </Text>
        </Tooltip>
      </Flex>
    </Box>
  )
}

export default SiteRoutingFlowDiagram
