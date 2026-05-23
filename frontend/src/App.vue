<template>
  <div class="container">
    <div class="header">
      <h1>eBPF 系统调用监控</h1>
      <p>实时监控系统调用频率 - 基于 eBPF + InfluxDB + Vue3</p>
    </div>

    <div class="tabs">
      <button 
        class="tab-btn" 
        :class="{ active: activeTab === 'frequency' }"
        @click="activeTab = 'frequency'"
      >
        📈 调用频率趋势
      </button>
      <button 
        class="tab-btn" 
        :class="{ active: activeTab === 'callchain' }"
        @click="activeTab = 'callchain'"
      >
        🔗 调用链追踪 (桑基图)
      </button>
      <button 
        class="tab-btn" 
        :class="{ active: activeTab === 'toplist' }"
        @click="activeTab = 'toplist'"
      >
        🏆 热门系统调用
      </button>
    </div>

    <div class="stats-grid">
      <div class="stat-card">
        <h3>总调用次数</h3>
        <div class="value">{{ totalSyscalls }}</div>
      </div>
      <div class="stat-card">
        <h3>活跃进程</h3>
        <div class="value">{{ processes.length }}</div>
      </div>
      <div class="stat-card">
        <h3>系统调用种类</h3>
        <div class="value">{{ syscalls.length }}</div>
      </div>
      <div class="stat-card">
        <h3>时间范围</h3>
        <div class="value">{{ timeRangeLabel }}</div>
      </div>
    </div>

    <div class="controls">
      <div class="control-group">
        <label>时间范围</label>
        <select v-model="selectedTimeRange" @change="fetchActiveTabData">
          <option value="-15m">最近 15 分钟</option>
          <option value="-1h">最近 1 小时</option>
          <option value="-6h">最近 6 小时</option>
          <option value="-24h">最近 24 小时</option>
        </select>
      </div>

      <div class="control-group">
        <label>进程过滤</label>
        <select v-model="selectedProcess" @change="fetchActiveTabData">
          <option value="">所有进程</option>
          <option v-for="proc in processes" :key="proc" :value="proc">{{ proc }}</option>
        </select>
      </div>

      <div class="control-group">
        <label>&nbsp;</label>
        <button class="btn" @click="fetchActiveTabData">🔄 刷新数据</button>
      </div>
    </div>

    <div v-show="activeTab === 'frequency'" class="chart-container">
      <h2>系统调用频率趋势</h2>
      <div class="control-group" style="margin-bottom: 15px;">
        <label>聚合窗口</label>
        <select v-model="windowSize" @change="fetchFrequencyData">
          <option value="10s">10 秒</option>
          <option value="30s">30 秒</option>
          <option value="1m">1 分钟</option>
          <option value="5m">5 分钟</option>
        </select>
      </div>
      <SyscallChart :data="chartData" :loading="loading" />
    </div>

    <div v-show="activeTab === 'callchain'" class="chart-container">
      <h2>系统调用链追踪 - 桑基图</h2>
      <p class="chart-desc">展示同一进程中系统调用之间的转换关系和频率</p>
      <div class="control-group" style="margin-bottom: 15px;">
        <label>最小调用次数过滤</label>
        <select v-model="minCount" @change="fetchSankeyData">
          <option value="1">1 次以上</option>
          <option value="5">5 次以上</option>
          <option value="10">10 次以上</option>
          <option value="50">50 次以上</option>
        </select>
      </div>
      <SankeyChart :data="sankeyData" :loading="loading" />
      <p class="chart-info" v-if="sankeyData.nodes && sankeyData.nodes.length > 0">
        共 {{ sankeyData.nodes.length }} 个节点，{{ sankeyData.links.length }} 条调用链路，总转换次数 {{ sankeyData.total_transitions || 0 }}
      </p>
    </div>

    <div v-show="activeTab === 'toplist'" class="chart-container">
      <h2>热门系统调用 Top 15</h2>
      <div class="toplist-container">
        <div v-if="loading" class="loading">
          <div class="spinner"></div>
        </div>
        <div v-else class="toplist">
          <div 
            v-for="(item, index) in topSyscalls" 
            :key="item.name"
            class="toplist-item"
          >
            <div class="rank" :class="{ 'top3': index < 3 }">{{ index + 1 }}</div>
            <div class="name">{{ item.name }}</div>
            <div class="bar-wrapper">
              <div 
                class="bar" 
                :style="{ width: getBarWidth(item.count) + '%', background: getBarColor(index) }"
              ></div>
            </div>
            <div class="count">{{ item.count.toLocaleString() }}</div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import SyscallChart from './components/SyscallChart.vue'
import SankeyChart from './components/SankeyChart.vue'

const loading = ref(false)
const activeTab = ref('frequency')

const chartData = ref([])
const sankeyData = ref({ nodes: [], links: [], total_transitions: 0 })
const topSyscalls = ref([])

const processes = ref([])
const syscalls = ref([])

const selectedTimeRange = ref('-1h')
const selectedProcess = ref('')
const windowSize = ref('1m')
const minCount = ref(5)

const totalSyscalls = computed(() => {
  return chartData.value.reduce((sum, d) => sum + d.count, 0)
})

const timeRangeLabel = computed(() => {
  const labels = {
    '-15m': '15分钟',
    '-1h': '1小时',
    '-6h': '6小时',
    '-24h': '24小时'
  }
  return labels[selectedTimeRange.value] || '1小时'
})

const maxCount = computed(() => {
  if (topSyscalls.value.length === 0) return 1
  return topSyscalls.value[0].count
})

function getBarWidth(count) {
  return (count / maxCount.value) * 100
}

function getBarColor(index) {
  const colors = [
    'linear-gradient(90deg, #667eea, #764ba2)',
    'linear-gradient(90deg, #f093fb, #f5576c)',
    'linear-gradient(90deg, #4facfe, #00f2fe)',
    'linear-gradient(90deg, #43e97b, #38f9d7)',
    'linear-gradient(90deg, #fa709a, #fee140)',
  ]
  return colors[index % colors.length]
}

async function fetchProcesses() {
  try {
    const res = await fetch('/api/processes')
    processes.value = await res.json()
  } catch (e) {
    console.error('Failed to fetch processes:', e)
  }
}

async function fetchSyscalls() {
  try {
    const res = await fetch('/api/syscalls')
    syscalls.value = await res.json()
  } catch (e) {
    console.error('Failed to fetch syscalls:', e)
  }
}

async function fetchFrequencyData() {
  loading.value = true
  try {
    const params = new URLSearchParams({
      start: selectedTimeRange.value,
      window: windowSize.value
    })
    if (selectedProcess.value) {
      params.append('process', selectedProcess.value)
    }
    
    const res = await fetch(`/api/syscalls/frequency?${params}`)
    chartData.value = await res.json()
  } catch (e) {
    console.error('Failed to fetch data:', e)
    chartData.value = []
  } finally {
    loading.value = false
  }
}

async function fetchSankeyData() {
  loading.value = true
  try {
    const params = new URLSearchParams({
      start: selectedTimeRange.value,
      min_count: minCount.value,
      max_nodes: 25
    })
    if (selectedProcess.value) {
      params.append('process', selectedProcess.value)
    }
    
    const res = await fetch(`/api/callchain/sankey?${params}`)
    sankeyData.value = await res.json()
  } catch (e) {
    console.error('Failed to fetch sankey data:', e)
    sankeyData.value = { nodes: [], links: [], total_transitions: 0 }
  } finally {
    loading.value = false
  }
}

async function fetchTopSyscalls() {
  loading.value = true
  try {
    const params = new URLSearchParams({
      start: selectedTimeRange.value,
      limit: 15
    })
    
    const res = await fetch(`/api/syscalls/top?${params}`)
    topSyscalls.value = await res.json()
  } catch (e) {
    console.error('Failed to fetch top syscalls:', e)
    topSyscalls.value = []
  } finally {
    loading.value = false
  }
}

function fetchActiveTabData() {
  switch (activeTab.value) {
    case 'frequency':
      fetchFrequencyData()
      break
    case 'callchain':
      fetchSankeyData()
      break
    case 'toplist':
      fetchTopSyscalls()
      break
  }
}

function startAutoRefresh() {
  setInterval(() => {
    fetchActiveTabData()
    fetchProcesses()
  }, 15000)
}

onMounted(() => {
  fetchProcesses()
  fetchSyscalls()
  fetchFrequencyData()
  startAutoRefresh()
})

watch(activeTab, (newTab) => {
  if (newTab === 'callchain' && sankeyData.value.nodes.length === 0) {
    fetchSankeyData()
  } else if (newTab === 'toplist' && topSyscalls.value.length === 0) {
    fetchTopSyscalls()
  }
})
</script>

<style scoped>
.tabs {
  display: flex;
  gap: 10px;
  margin-bottom: 30px;
  flex-wrap: wrap;
}

.tab-btn {
  padding: 12px 24px;
  border: none;
  border-radius: 8px;
  background: #2a2a4a;
  color: #aaa;
  font-size: 1rem;
  cursor: pointer;
  transition: all 0.2s;
}

.tab-btn:hover {
  background: #3a3a5a;
  color: #fff;
}

.tab-btn.active {
  background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
  color: #fff;
  box-shadow: 0 4px 15px rgba(102, 126, 234, 0.4);
}

.chart-desc {
  color: #888;
  margin-bottom: 20px;
  font-size: 0.9rem;
}

.chart-info {
  text-align: center;
  color: #888;
  margin-top: 15px;
  font-size: 0.85rem;
}

.toplist-container {
  min-height: 400px;
}

.toplist {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.toplist-item {
  display: flex;
  align-items: center;
  gap: 15px;
  padding: 12px 15px;
  background: rgba(255, 255, 255, 0.03);
  border-radius: 8px;
  transition: background 0.2s;
}

.toplist-item:hover {
  background: rgba(255, 255, 255, 0.06);
}

.rank {
  width: 30px;
  height: 30px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  background: #3a3a5a;
  color: #888;
  font-weight: bold;
  font-size: 0.9rem;
}

.rank.top3 {
  background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
  color: #fff;
}

.name {
  width: 150px;
  font-weight: 500;
  color: #fff;
  font-family: 'Consolas', 'Monaco', monospace;
}

.bar-wrapper {
  flex: 1;
  height: 20px;
  background: rgba(255, 255, 255, 0.05);
  border-radius: 10px;
  overflow: hidden;
}

.bar {
  height: 100%;
  border-radius: 10px;
  transition: width 0.5s ease;
}

.count {
  width: 100px;
  text-align: right;
  color: #888;
  font-family: 'Consolas', 'Monaco', monospace;
}
</style>
