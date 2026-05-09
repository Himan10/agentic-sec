import { BrowserRouter, Routes, Route, NavLink } from 'react-router-dom';
import RulesPage from './pages/RulesPage';
import RuleDetailPage from './pages/RuleDetailPage';
import TestingPage from './pages/TestingPage';
import DashboardPage from './pages/DashboardPage';
import IngestionPage from './pages/IngestionPage';
import ConversionPage from './pages/ConversionPage';
import AnalysisPage from './pages/AnalysisPage';
import ReviewBoardPage from './pages/ReviewBoardPage';
import ChatPage from './pages/ChatPage';

function App() {
  return (
    <BrowserRouter>
      <div className="min-h-screen bg-gray-50">
        {/* Navigation */}
        <nav className="bg-white border-b border-gray-200">
          <div className="max-w-7xl mx-auto px-4">
            <div className="flex items-center justify-between h-14">
              <div className="flex items-center gap-8">
                <span className="font-bold text-lg text-gray-900">Agentic.sec</span>
                <div className="flex gap-4">
                  <NavLink
                    to="/"
                    end
                    className={({ isActive }) =>
                      `px-3 py-2 text-sm font-medium ${isActive ? 'text-blue-600' : 'text-gray-600 hover:text-gray-900'}`
                    }
                  >
                    Agent
                  </NavLink>
                  <NavLink
                    to="/rules"
                    className={({ isActive }) =>
                      `px-3 py-2 text-sm ${isActive ? 'text-blue-600 font-medium' : 'text-gray-600 hover:text-gray-900'}`
                    }
                  >
                    Rules
                  </NavLink>
                  <NavLink
                    to="/testing"
                    className={({ isActive }) =>
                      `px-3 py-2 text-sm ${isActive ? 'text-blue-600 font-medium' : 'text-gray-600 hover:text-gray-900'}`
                    }
                  >
                    Testing
                  </NavLink>
                  <NavLink
                    to="/ingestion"
                    className={({ isActive }) =>
                      `px-3 py-2 text-sm ${isActive ? 'text-blue-600 font-medium' : 'text-gray-600 hover:text-gray-900'}`
                    }
                  >
                    Ingestion
                  </NavLink>
                  <NavLink
                    to="/conversion"
                    className={({ isActive }) =>
                      `px-3 py-2 text-sm ${isActive ? 'text-blue-600 font-medium' : 'text-gray-600 hover:text-gray-900'}`
                    }
                  >
                    Conversion
                  </NavLink>
                  <NavLink
                    to="/analysis"
                    className={({ isActive }) =>
                      `px-3 py-2 text-sm ${isActive ? 'text-blue-600 font-medium' : 'text-gray-600 hover:text-gray-900'}`
                    }
                  >
                    Analysis
                  </NavLink>
                  <NavLink
                    to="/review"
                    className={({ isActive }) =>
                      `px-3 py-2 text-sm font-medium ${isActive ? 'text-blue-600' : 'text-blue-500 hover:text-blue-700'}`
                    }
                  >
                    Review Board
                  </NavLink>
                </div>
              </div>
            </div>
          </div>
        </nav>

        {/* Main Content */}
        <main className="max-w-7xl mx-auto px-4 py-6 [&:has(.chat-page)]:max-w-none [&:has(.chat-page)]:px-0 [&:has(.chat-page)]:py-0">
          <Routes>
            <Route path="/" element={<div className="chat-page -mx-4 -my-6"><ChatPage /></div>} />
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/rules" element={<RulesPage />} />
            <Route path="/rules/:id" element={<RuleDetailPage />} />
            <Route path="/testing" element={<TestingPage />} />
            <Route path="/ingestion" element={<IngestionPage />} />
            <Route path="/conversion" element={<ConversionPage />} />
            <Route path="/analysis" element={<AnalysisPage />} />
            <Route path="/review" element={<ReviewBoardPage />} />
            <Route path="/review/:id" element={<ReviewBoardPage />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  );
}

export default App;
