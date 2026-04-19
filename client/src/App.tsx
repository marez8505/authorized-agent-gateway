import { Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { Overview } from './pages/Overview';
import { Actions } from './pages/Actions';
import { Approvals } from './pages/Approvals';
import { Audit } from './pages/Audit';
import { Policy } from './pages/Policy';
import { Connectors } from './pages/Connectors';

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="/actions" element={<Actions />} />
        <Route path="/approvals" element={<Approvals />} />
        <Route path="/audit" element={<Audit />} />
        <Route path="/policy" element={<Policy />} />
        <Route path="/connectors" element={<Connectors />} />
      </Route>
    </Routes>
  );
}
